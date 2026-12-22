
undefined8 btreeInvokeBusyHandler(long param_1)

{
  long lVar1;
  undefined8 uVar2;
  
  lVar1 = *(long *)(param_1 + 8);
  if ((*(code **)(lVar1 + 0x278) != (code *)0x0) && (-1 < *(int *)(lVar1 + 0x288))) {
    uVar2 = (**(code **)(lVar1 + 0x278))(*(undefined8 *)(lVar1 + 0x280));
    if ((int)uVar2 != 0) {
      *(int *)(lVar1 + 0x288) = *(int *)(lVar1 + 0x288) + 1;
      return uVar2;
    }
    *(undefined4 *)(lVar1 + 0x288) = 0xffffffff;
  }
  return 0;
}

