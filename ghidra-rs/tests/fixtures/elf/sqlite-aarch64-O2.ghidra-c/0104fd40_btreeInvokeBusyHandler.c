
undefined8 btreeInvokeBusyHandler(long param_1)

{
  undefined8 uVar1;
  int iVar2;
  long lVar3;
  
  lVar3 = *(long *)(param_1 + 8);
  if ((*(code **)(lVar3 + 0x278) == (code *)0x0) || (*(int *)(lVar3 + 0x288) < 0)) {
    uVar1 = 0;
  }
  else {
    uVar1 = (**(code **)(lVar3 + 0x278))(*(undefined8 *)(lVar3 + 0x280));
    if ((int)uVar1 == 0) {
      iVar2 = -1;
    }
    else {
      iVar2 = *(int *)(lVar3 + 0x288) + 1;
    }
    *(int *)(lVar3 + 0x288) = iVar2;
  }
  return uVar1;
}

