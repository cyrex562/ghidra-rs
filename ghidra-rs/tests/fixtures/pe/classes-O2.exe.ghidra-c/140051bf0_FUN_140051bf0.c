
undefined1 (*) [10] FUN_140051bf0(undefined1 (*param_1) [10],wchar_t *param_2,longlong *param_3)

{
  wchar_t wVar1;
  UINT CodePage;
  int iVar2;
  size_t sVar3;
  byte *lpMultiByteStr;
  ulonglong uVar4;
  wchar_t *lpWideCharStr;
  uint uVar5;
  ulonglong uVar6;
  undefined1 local_88 [10];
  undefined1 *local_78;
  longlong *local_70;
  undefined1 local_68 [10];
  
  CodePage = ___lc_codepage_func();
  sVar3 = wcslen(param_2);
  iVar2 = ___mb_cur_max_func();
  lpMultiByteStr = malloc((longlong)iVar2 * (sVar3 + 1));
  wVar1 = *param_2;
  if (CodePage == 0) {
    if ((ushort)(wVar1 + L'\xffff') < 0xff) {
      uVar5 = 1;
      uVar6 = 0;
      do {
        lpMultiByteStr[uVar6] = (byte)wVar1;
        uVar6 = (ulonglong)uVar5;
        wVar1 = param_2[uVar6];
        uVar5 = uVar5 + 1;
      } while ((ushort)(wVar1 + L'\xffff') < 0xff);
    }
    else {
      uVar6 = 0;
    }
  }
  else {
    uVar6 = 0;
    if (wVar1 != L'\0') {
      local_68._0_8_ = param_1;
      uVar4 = 1;
      lpWideCharStr = param_2;
      local_70 = param_3;
      do {
        iVar2 = ___mb_cur_max_func();
        iVar2 = WideCharToMultiByte(CodePage,0x220,lpWideCharStr,1,
                                    (LPSTR)(lpMultiByteStr + (int)uVar6),iVar2,(LPCSTR)0x0,
                                    (LPBOOL)0x0);
        uVar5 = (int)uVar6 + iVar2;
        uVar6 = (ulonglong)uVar5;
        if (param_2[uVar4] == L'\0') break;
        lpWideCharStr = param_2 + uVar4;
        uVar4 = (ulonglong)((int)uVar4 + 1);
      } while (iVar2 != 0);
      uVar6 = (ulonglong)(int)uVar5;
      param_1 = (undefined1 (*) [10])local_68._0_8_;
      param_3 = local_70;
    }
  }
  lpMultiByteStr[uVar6] = 0;
  FUN_1400367a0((undefined8 *)local_88,lpMultiByteStr,(longlong *)&local_78);
  local_68 = local_88;
  if (param_3 != (longlong *)0x0) {
    *local_78 = 0;
    iVar2 = MultiByteToWideChar(CodePage,8,(LPCSTR)lpMultiByteStr,-1,(LPWSTR)0x0,0);
    *param_3 = (longlong)(param_2 + (iVar2 + -1 + (uint)(iVar2 == 0)));
  }
  free(lpMultiByteStr);
  *param_1 = local_68;
  return param_1;
}

