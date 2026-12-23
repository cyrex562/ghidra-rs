
undefined8 FUN_140021cb0(longlong param_1)

{
  longlong lVar1;
  undefined8 uVar2;
  int iVar3;
  
  lVar1 = *(longlong *)(param_1 + 8);
  uVar2 = 0;
  if ((*(code **)(lVar1 + 0x280) != (code *)0x0) && (-1 < *(int *)(lVar1 + 0x290))) {
    uVar2 = (**(code **)(lVar1 + 0x280))(*(undefined8 *)(lVar1 + 0x288));
    if ((int)uVar2 == 0) {
      iVar3 = -1;
    }
    else {
      iVar3 = *(int *)(lVar1 + 0x290) + 1;
    }
    *(int *)(lVar1 + 0x290) = iVar3;
  }
  return uVar2;
}

