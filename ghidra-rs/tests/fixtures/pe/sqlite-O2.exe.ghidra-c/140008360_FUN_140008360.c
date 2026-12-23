
ulonglong FUN_140008360(undefined8 param_1,int param_2,longlong param_3)

{
  uint uVar1;
  ulonglong uVar2;
  
  uVar2 = (*(code *)PTR_GetLastError_14011c278)();
  if (0 < param_2) {
    uVar1 = (uint)uVar2;
    uVar2 = uVar2 & 0xffffffff;
    FUN_14001f4e0(uVar1,param_2,param_3);
  }
  return uVar2;
}

