//go:build windows

package main

import (
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Minimal native Win32 UI keeps the public installer independent of PowerShell,
// Python, .NET, WebView and third-party GUI runtimes.
type point struct{ X, Y int32 }
type message struct {
	Hwnd           windows.Handle
	Msg            uint32
	WParam, LParam uintptr
	Time           uint32
	Pt             point
}
type wndClassEx struct {
	Size                     uint32
	Style                    uint32
	WndProc                  uintptr
	ClsExtra, WndExtra       int32
	Instance                 windows.Handle
	Icon, Cursor, Background windows.Handle
	MenuName, ClassName      *uint16
	IconSmall                windows.Handle
}

var (
	user32                  = windows.NewLazySystemDLL("user32.dll")
	gdi32                   = windows.NewLazySystemDLL("gdi32.dll")
	kernel32                = windows.NewLazySystemDLL("kernel32.dll")
	procRegisterClassEx     = user32.NewProc("RegisterClassExW")
	procCreateWindowEx      = user32.NewProc("CreateWindowExW")
	procDefWindowProc       = user32.NewProc("DefWindowProcW")
	procShowWindow          = user32.NewProc("ShowWindow")
	procUpdateWindow        = user32.NewProc("UpdateWindow")
	procGetMessage          = user32.NewProc("GetMessageW")
	procTranslateMessage    = user32.NewProc("TranslateMessage")
	procDispatchMessage     = user32.NewProc("DispatchMessageW")
	procPostQuitMessage     = user32.NewProc("PostQuitMessage")
	procSendMessage         = user32.NewProc("SendMessageW")
	procPostMessage         = user32.NewProc("PostMessageW")
	procSetWindowText       = user32.NewProc("SetWindowTextW")
	procGetWindowText       = user32.NewProc("GetWindowTextW")
	procGetWindowTextLength = user32.NewProc("GetWindowTextLengthW")
	procEnableWindow        = user32.NewProc("EnableWindow")
	procMessageBox          = user32.NewProc("MessageBoxW")
	procDestroyWindow       = user32.NewProc("DestroyWindow")
	procGetSystemMetrics    = user32.NewProc("GetSystemMetrics")
	procLoadCursor          = user32.NewProc("LoadCursorW")
	procGetStockObject      = gdi32.NewProc("GetStockObject")
	procGetModuleHandle     = kernel32.NewProc("GetModuleHandleW")
)

const (
	windowStyle       = 0x02CA0000 // caption, system menu, minimize, clip child controls
	wsChild           = 0x40000000
	wsVisible         = 0x10000000
	wsTabStop         = 0x00010000
	esAutoHScroll     = 0x0080
	esPassword        = 0x0020
	wmCreate          = 0x0001
	wmDestroy         = 0x0002
	wmClose           = 0x0010
	wmCommand         = 0x0111
	wmSetFont         = 0x0030
	emSetPasswordChar = 0x00CC
	wmAppDone         = 0x8001
	wmAppAutoRemove   = 0x8002
	swShow            = 5
	mbOK              = 0
	mbIconError       = 0x10
	mbIconInformation = 0x40
	idEdit            = 1001
	idShow            = 1002
	idInstall         = 1003
	idRemove          = 1004
)

var (
	mainWindow, editControl, showControl, installButton, removeButton windows.Handle
	uiBusy                                                            bool
	resultMu                                                          sync.Mutex
	resultText                                                        string
	resultErr                                                         error
	autoRemove                                                        bool
)

func utf16(value string) *uint16 { return windows.StringToUTF16Ptr(value) }

func setText(handle windows.Handle, value string) {
	procSetWindowText.Call(uintptr(handle), uintptr(unsafe.Pointer(utf16(value))))
}

func getText(handle windows.Handle) string {
	length, _, _ := procGetWindowTextLength.Call(uintptr(handle))
	buffer := make([]uint16, length+1)
	procGetWindowText.Call(uintptr(handle), uintptr(unsafe.Pointer(&buffer[0])), length+1)
	return windows.UTF16ToString(buffer)
}

func enableControls(enabled bool) {
	value := uintptr(0)
	if enabled {
		value = 1
	}
	procEnableWindow.Call(uintptr(editControl), value)
	procEnableWindow.Call(uintptr(showControl), value)
	procEnableWindow.Call(uintptr(installButton), value)
	procEnableWindow.Call(uintptr(removeButton), value)
}

func beginOperation(remove bool) {
	if uiBusy {
		return
	}
	raw := ""
	if remove {
		// MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2. Enter defaults to “No”.
		answer, _, _ := procMessageBox.Call(uintptr(mainWindow), uintptr(unsafe.Pointer(utf16("Удалить PrivetDNS Connect и восстановить прежние настройки DNS?"))), uintptr(unsafe.Pointer(utf16("Отключить PrivetDNS?"))), 0x124)
		if answer != 6 {
			return
		}
	} else {
		raw = strings.TrimSpace(getText(editControl))
		if _, err := validatePersonalURL(raw); err != nil {
			setStatus("Проверьте личную DoH-ссылку из кабинета.", danger)
			procSetFocus.Call(uintptr(editControl))
			procSendMessage.Call(uintptr(editControl), 0x00B1, 0, ^uintptr(0))
			return
		}
	}
	uiBusy, removing = true, remove
	reveal(false)
	enableControls(false)
	if remove {
		setStatus("Восстанавливаем прежние настройки DNS…", accent)
	} else {
		setText(editControl, "")
		setStatus("Подключаем PrivetDNS…", accent)
	}
	go func() {
		var text string
		var err error
		if remove {
			text, err = uninstall()
		} else {
			text, err = install(raw)
		}
		raw = ""
		resultMu.Lock()
		resultText, resultErr = text, err
		resultMu.Unlock()
		procPostMessage.Call(uintptr(mainWindow), wmAppDone, 0, 0)
	}()
}

func windowProc(hwnd windows.Handle, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmCreate:
		mainWindow = hwnd
		editControl = control("EDIT", "", esAutoHScroll|esPassword, idEdit)
		showControl = control("BUTTON", "Показать", 11, idShow)
		installButton = control("BUTTON", "Подключить", 11, idInstall)
		removeButton = control("BUTTON", "Отключить", 11, idRemove)
		if editControl == 0 || showControl == 0 || installButton == 0 || removeButton == 0 {
			return ^uintptr(0)
		}
		procSendMessage.Call(uintptr(editControl), 0x00C5, 512, 0) // EM_SETLIMITTEXT
		reveal(false)
		layout()
		procSendMessage.Call(uintptr(editControl), 0x1501, 1, uintptr(unsafe.Pointer(utf16("Вставьте ссылку из кабинета")))) // EM_SETCUEBANNER
		if autoRemove {
			procPostMessage.Call(uintptr(hwnd), wmAppAutoRemove, 0, 0)
		}
		return 0
		// These messages pass a pointer to a Windows-owned structure in LPARAM.
	// The pointer is valid only for the duration of this callback.
	case 0x02E0: // WM_DPICHANGED
		bounds := *(**rect)(unsafe.Pointer(&lParam))
		dpi = int32(wParam & 0xffff)
		width, height := frameSize()
		procSetWindowPos.Call(uintptr(hwnd), 0, uintptr(bounds.Left), uintptr(bounds.Top), width, height, 0x14)
		layout()
		return 0
	case 0x000F: // WM_PAINT
		paintWindow(hwnd)
		return 0
	case 0x002B: // WM_DRAWITEM
		paintButton(*(**drawItem)(unsafe.Pointer(&lParam)))
		return 1
	case 0x0133, 0x0138: // WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC
		procSetTextColor.Call(wParam, rgb(ink))
		procSetBkColor.Call(wParam, rgb(white))
		brush, _, _ := procGetStockObject.Call(0)
		return brush
	case wmCommand:
		if uiBusy {
			return 0
		}
		id, notification := int(wParam&0xffff), wParam>>16
		if id == idEdit {
			if notification == 0x300 { // EN_CHANGE
				removing = false
				raw := strings.TrimSpace(getText(editControl))
				if raw == "" {
					setStatus(idleText, muted)
				} else if _, err := validatePersonalURL(raw); err == nil {
					setStatus("Ссылка готова к подключению", success)
				} else {
					setStatus("Проверьте личную DoH-ссылку из кабинета.", danger)
				}
			} else if notification == 0x100 || notification == 0x200 {
				invalidate(mainWindow)
			}
			return 0
		}
		if notification != 0 {
			return 0
		}
		switch id {
		case idShow:
			reveal(!revealed)
		case idInstall:
			beginOperation(false)
		case idRemove:
			beginOperation(true)
		}
		return 0
	case wmAppAutoRemove:
		beginOperation(true)
		return 0
	case wmAppDone:
		resultMu.Lock()
		text, err := resultText, resultErr
		resultMu.Unlock()
		uiBusy = false
		enableControls(true)
		procSetFocus.Call(uintptr(editControl))
		if err != nil {
			if removing {
				setStatus("Не удалось отключить PrivetDNS.", danger)
			} else {
				setStatus("Не удалось подключить PrivetDNS.", danger)
			}
			procMessageBox.Call(uintptr(hwnd), uintptr(unsafe.Pointer(utf16(err.Error()))), uintptr(unsafe.Pointer(utf16("PrivetDNS — ошибка"))), mbOK|mbIconError)
		} else {
			if removing {
				setStatus("PrivetDNS отключён", muted)
			} else {
				setStatus("PrivetDNS подключён", success)
			}
			procMessageBox.Call(uintptr(hwnd), uintptr(unsafe.Pointer(utf16(text))), uintptr(unsafe.Pointer(utf16("PrivetDNS"))), mbOK|mbIconInformation)
		}
		return 0
	case wmClose:
		if uiBusy {
			procMessageBox.Call(uintptr(hwnd), uintptr(unsafe.Pointer(utf16("Дождитесь завершения операции."))), uintptr(unsafe.Pointer(utf16("PrivetDNS"))), mbOK|mbIconInformation)
			return 0
		}
		procDestroyWindow.Call(uintptr(hwnd))
		return 0
	case wmDestroy:
		releaseGraphics()
		procPostQuitMessage.Call(0)
		return 0
	}
	value, _, _ := procDefWindowProc.Call(uintptr(hwnd), uintptr(msg), wParam, lParam)
	return value
}

func runUI() error {
	instance, _, _ := procGetModuleHandle.Call(0)
	module = instance
	scale, _, _ := procSystemDPI.Call()
	if scale > 0 {
		dpi = int32(scale)
	}
	className := utf16("PrivetDNSSetupWindow")
	cursor, _, _ := procLoadCursor.Call(0, 32512)
	callback := syscall.NewCallback(windowProc)
	class := wndClassEx{Size: uint32(unsafe.Sizeof(wndClassEx{})), WndProc: callback, Instance: windows.Handle(instance), Cursor: windows.Handle(cursor), Icon: windows.Handle(loadIcon(32)), IconSmall: windows.Handle(loadIcon(16)), ClassName: className}
	registered, _, registerErr := procRegisterClassEx.Call(uintptr(unsafe.Pointer(&class)))
	if registered == 0 {
		return registerErr
	}
	width, height := frameSize()
	screenW, _, _ := procGetSystemMetrics.Call(0)
	screenH, _, _ := procGetSystemMetrics.Call(1)
	x, y := (int32(screenW)-int32(width))/2, (int32(screenH)-int32(height))/2
	hwnd, _, createErr := procCreateWindowEx.Call(0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(utf16("PrivetDNS Connect"))), windowStyle,
		uintptr(x), uintptr(y), uintptr(width), uintptr(height), 0, 0, instance, 0)
	if hwnd == 0 {
		return createErr
	}
	mainWindow = windows.Handle(hwnd)
	procShowWindow.Call(hwnd, swShow)
	procUpdateWindow.Call(hwnd)
	procSetFocus.Call(uintptr(editControl))
	var msg message
	for {
		result, _, err := procGetMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(result) == -1 {
			return err
		}
		if result == 0 {
			break
		}
		if keyboard(&msg) {
			continue
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))
	}
	runtime.KeepAlive(callback)
	return nil
}

const (
	ink      = 0x102345
	muted    = 0x526582
	accent   = 0x2455d6
	white    = 0xffffff
	success  = 0x157349
	danger   = 0xb13641
	idleText = "Не передавайте личную ссылку другим людям."
)

var (
	procSetFocus     = user32.NewProc("SetFocus")
	procGetFocus     = user32.NewProc("GetFocus")
	procGetKeyState  = user32.NewProc("GetKeyState")
	procNextTab      = user32.NewProc("GetNextDlgTabItem")
	procSystemDPI    = user32.NewProc("GetDpiForSystem")
	procSetWindowPos = user32.NewProc("SetWindowPos")
	procAdjustRect   = user32.NewProc("AdjustWindowRectExForDpi")
	procInvalidate   = user32.NewProc("InvalidateRect")
	procBeginPaint   = user32.NewProc("BeginPaint")
	procEndPaint     = user32.NewProc("EndPaint")
	procDrawText     = user32.NewProc("DrawTextW")
	procFillRect     = user32.NewProc("FillRect")
	procLoadImage    = user32.NewProc("LoadImageW")
	procDrawIcon     = user32.NewProc("DrawIconEx")
	procDestroyIcon  = user32.NewProc("DestroyIcon")
	procCreateFont   = gdi32.NewProc("CreateFontW")
	procDelete       = gdi32.NewProc("DeleteObject")
	procSelect       = gdi32.NewProc("SelectObject")
	procSetTextColor = gdi32.NewProc("SetTextColor")
	procSetBkColor   = gdi32.NewProc("SetBkColor")
	procSetBkMode    = gdi32.NewProc("SetBkMode")
	procBrush        = gdi32.NewProc("CreateSolidBrush")
	procPen          = gdi32.NewProc("CreatePen")
	procRoundRect    = gdi32.NewProc("RoundRect")
	procCurve        = gdi32.NewProc("PolyBezier")
)

var (
	module, mark                                          uintptr
	dpi                                                   int32 = 96
	fontTitle, fontLabel, fontText, fontSmall, fontAction uintptr
	revealed, removing                                    bool
	status                                                = idleText
	statusColor                                           = muted
)

type rect struct{ Left, Top, Right, Bottom int32 }
type paintInfo struct {
	dc              uintptr
	erase           int32
	area            rect
	restore, update int32
	reserved        [32]byte
}
type drawItem struct {
	Kind, ID, Item, Action, State uint32
	Window, DC                    uintptr
	Area                          rect
	Data                          uintptr
}

func rgb(c int) uintptr { return uintptr((c&255)<<16 | c&0xff00 | (c>>16)&255) }

func scale(v int32) int32 { return (v*dpi + 48) / 96 }

func px(v int32) uintptr { return uintptr(scale(v)) }

func box(x, y, w, h int32) rect { return rect{scale(x), scale(y), scale(x + w), scale(y + h)} }

func frameSize() (uintptr, uintptr) {
	r := box(0, 0, 562, 390)
	procAdjustRect.Call(uintptr(unsafe.Pointer(&r)), windowStyle, 0, 0, uintptr(dpi))
	return uintptr(r.Right - r.Left), uintptr(r.Bottom - r.Top)
}

func invalidate(h windows.Handle) {
	procInvalidate.Call(uintptr(h), 0, 0)
}

func control(class, text string, style, id uintptr) windows.Handle {
	h, _, _ := procCreateWindowEx.Call(0, uintptr(unsafe.Pointer(utf16(class))), uintptr(unsafe.Pointer(utf16(text))),
		wsChild|wsVisible|wsTabStop|style, 0, 0, 0, 0, uintptr(mainWindow), id, module, 0)
	return windows.Handle(h)
}

func loadIcon(size int32) uintptr {
	// rsrc assigns ID 1 to the manifest and ID 2 to the first icon group.
	icon, _, _ := procLoadImage.Call(module, 2, 1, px(size), px(size), 0)
	return icon
}

func makeFont(height int32, weight uintptr) uintptr {
	f, _, _ := procCreateFont.Call(uintptr(-scale(height)), 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(utf16("Segoe UI"))))
	return f
}

func releaseGraphics() {
	for _, f := range []uintptr{fontTitle, fontLabel, fontText, fontSmall, fontAction} {
		if f != 0 {
			procDelete.Call(f)
		}
	}
	if mark != 0 {
		procDestroyIcon.Call(mark)
	}
}

func layout() {
	releaseGraphics()
	mark = loadIcon(62)
	fontTitle = makeFont(26, 700)
	fontLabel = makeFont(18, 600)
	fontAction = makeFont(16, 600)
	fontText = makeFont(15, 400)
	fontSmall = makeFont(14, 400)
	place := func(h windows.Handle, x, y, w, height int32, font uintptr) {
		procSendMessage.Call(uintptr(h), wmSetFont, font, 0)
		procSetWindowPos.Call(uintptr(h), 0, px(x), px(y), px(w), px(height), 0x14)
		invalidate(h)
	}
	place(editControl, 46, 203, 374, 24, fontText)
	place(showControl, 431, 196, 93, 36, fontSmall)
	place(installButton, 32, 292, 273, 48, fontAction)
	place(removeButton, 317, 292, 213, 48, fontAction)
	invalidate(mainWindow)
}

func setStatus(message string, color int) {
	status, statusColor = message, color
	invalidate(mainWindow)
}

func reveal(show bool) {
	revealed = show
	mask := uintptr('•')
	title := "Показать"
	if show {
		mask = 0
		title = "Скрыть"
	}
	procSendMessage.Call(uintptr(editControl), emSetPasswordChar, mask, 0)
	setText(showControl, title)
	invalidate(showControl)
	invalidate(editControl)
}

func keyboard(m *message) bool {
	if m.Msg != 0x100 {
		return false
	} // WM_KEYDOWN
	switch m.WParam {
	case 9:
		shift, _, _ := procGetKeyState.Call(0x10)
		next, _, _ := procNextTab.Call(uintptr(mainWindow), uintptr(m.Hwnd), (shift>>15)&1)
		if next != 0 {
			procSetFocus.Call(next)
		}
	case 13:
		if m.LParam&(1<<30) != 0 || uiBusy {
			return true
		}
		b := m.Hwnd
		if b != showControl && b != removeButton {
			b = installButton
		}
		procSendMessage.Call(uintptr(b), 0xF5, 0, 0) // BM_CLICK
	case 27:
		if revealed {
			reveal(false)
		} else {
			procPostMessage.Call(uintptr(mainWindow), wmClose, 0, 0)
		}
	default:
		return false
	}
	return true
}

func selectObject(dc, obj uintptr) uintptr { old, _, _ := procSelect.Call(dc, obj); return old }

func label(dc uintptr, text string, r rect, f uintptr, c int, center bool) {
	flags := uintptr(0x824) // DT_NOPREFIX | DT_SINGLELINE | DT_VCENTER
	if center {
		flags |= 1
	}
	old := selectObject(dc, f)
	procSetBkMode.Call(dc, 1)
	procSetTextColor.Call(dc, rgb(c))
	procDrawText.Call(dc, uintptr(unsafe.Pointer(utf16(text))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), flags)
	selectObject(dc, old)
}

func fill(dc uintptr, r rect, c int) {
	brush, _, _ := procBrush.Call(rgb(c))
	procFillRect.Call(dc, uintptr(unsafe.Pointer(&r)), brush)
	procDelete.Call(brush)
}

func rounded(dc uintptr, r rect, diameter int32, bg, border int) {
	brush, _, _ := procBrush.Call(rgb(bg))
	pen, _, _ := procPen.Call(0, px(1), rgb(border))
	oldBrush, oldPen := selectObject(dc, brush), selectObject(dc, pen)
	procRoundRect.Call(dc, uintptr(r.Left), uintptr(r.Top), uintptr(r.Right), uintptr(r.Bottom), px(diameter), px(diameter))
	selectObject(dc, oldBrush)
	selectObject(dc, oldPen)
	procDelete.Call(brush)
	procDelete.Call(pen)
}

func paintButton(item *drawItem) {
	dc, r := item.DC, item.Area
	fill(dc, r, white)
	fg, bg, outline := ink, white, 0xc0cfe6
	f := fontAction
	if item.ID == idInstall {
		fg, bg, outline = white, accent, accent
	}
	if item.ID == idShow {
		fg, outline, f = accent, white, fontSmall
	}
	switch {
	case item.State&4 != 0:
		fg, bg, outline = 0x71819b, 0xeff3fa, 0xe3eaf5
	case item.State&1 != 0:
		if item.ID == idInstall {
			bg, outline = 0x143cae, 0x143cae
		} else {
			bg = 0xe7efff
		}
	}
	rounded(dc, r, 18, bg, outline)
	if item.State&0x10 != 0 {
		d := scale(3)
		color := accent
		if item.ID == idInstall {
			color = white
		}
		rounded(dc, rect{r.Left + d, r.Top + d, r.Right - d, r.Bottom - d}, 12, bg, color)
	}
	label(dc, getText(windows.Handle(item.Window)), r, f, fg, true)
}

func signal(dc uintptr) {
	// Three DNS routes split off from a shared connection.
	for i, y := range []int32{24, 52, 80} {
		color := 0x93b5fb
		if i == 1 {
			color = accent
		}
		pen, _, _ := procPen.Call(0, px(2), rgb(color))
		old := selectObject(dc, pen)
		pts := [4]point{{scale(414), scale(52)}, {scale(465), scale(52)}, {scale(460), scale(y)}, {scale(510), scale(y)}}
		procCurve.Call(dc, uintptr(unsafe.Pointer(&pts[0])), 4)
		selectObject(dc, old)
		procDelete.Call(pen)
		rounded(dc, box(506, y-4, 9, 9), 9, color, color)
	}
	rounded(dc, box(405, 45, 15, 15), 15, white, accent)
	rounded(dc, box(409, 49, 7, 7), 7, accent, accent)
}

func paintWindow(hwnd windows.Handle) {
	var paint paintInfo
	dc, _, _ := procBeginPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&paint)))
	defer procEndPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&paint)))
	fill(dc, box(0, 0, 562, 390), white)
	fill(dc, box(0, 0, 562, 104), 0xedf4ff)
	procDrawIcon.Call(dc, px(27), px(21), mark, px(62), px(62), 0, 0, 3)
	label(dc, "PrivetDNS Connect", box(102, 20, 294, 37), fontTitle, ink, false)
	label(dc, "Windows  ·  "+setupVersion, box(103, 56, 290, 24), fontSmall, muted, false)
	signal(dc)
	label(dc, "Личная DoH-ссылка", box(32, 125, 498, 27), fontLabel, ink, false)
	label(dc, "Скопируйте её из карточки Windows в личном кабинете.", box(32, 153, 498, 24), fontText, muted, false)
	border := 0xb7c9e6
	focus, _, _ := procGetFocus.Call()
	if focus == uintptr(editControl) {
		border = accent
	}
	if statusColor == danger && !removing {
		border = danger
	}
	rounded(dc, box(32, 190, 498, 48), 18, white, border)
	fill(dc, box(427, 202, 1, 24), 0xd6e0ef)
	rounded(dc, box(33, 258, 8, 8), 8, statusColor, statusColor)
	label(dc, status, box(50, 249, 480, 25), fontSmall, statusColor, false)
	label(dc, "При отключении восстановятся прежние настройки DNS.", box(24, 349, 514, 26), fontSmall, muted, true)
}
