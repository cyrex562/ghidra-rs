
ulonglong FUN_140080800(longlong *param_1)

{
  longlong lVar1;
  ulonglong uVar2;
  undefined4 uVar3;
  
  lVar1 = *param_1;
  uVar2 = 0;
  if (((*(code **)(lVar1 + 0x1f8) != (code *)0x0) && (*(char *)(lVar1 + 0xc5) == '\0')) &&
     (*(char *)((longlong)param_1 + 0x10c) == '\0')) {
    uVar2 = (**(code **)(lVar1 + 0x1f8))(*(undefined8 *)(lVar1 + 0x200));
    if ((int)uVar2 == 1) {
      uVar3 = 0x17;
    }
    else {
      if ((uVar2 & 0xfffffffd) == 0) {
        return uVar2;
      }
      uVar3 = 1;
    }
    FUN_1400117e0(param_1);
    *(undefined4 *)(param_1 + 3) = uVar3;
    uVar2 = 1;
  }
  return uVar2;
}

