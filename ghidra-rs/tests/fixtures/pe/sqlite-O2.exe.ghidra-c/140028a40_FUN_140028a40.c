
undefined8 FUN_140028a40(longlong param_1,uint param_2)

{
  ulonglong uVar1;
  undefined1 (*pauVar2) [16];
  int iVar3;
  undefined8 uVar4;
  longlong lVar5;
  ulonglong uVar6;
  longlong local_38;
  
  if (**(longlong **)(param_1 + 0x48) == 0) {
    return 0;
  }
  if (0xfc < (byte)(*(char *)(param_1 + 0x15) - 4U)) {
    return 0;
  }
  uVar1 = *(ulonglong *)(param_1 + 0xc0);
  uVar4 = (**(code **)(**(longlong **)(param_1 + 0x48) + 0x30))();
  if ((int)uVar4 != 0) {
    return uVar4;
  }
  uVar6 = (ulonglong)(int)uVar1;
  lVar5 = param_2 * uVar6;
  if (local_38 == lVar5) {
    return 0;
  }
  if (lVar5 < local_38) {
    uVar4 = (**(code **)(**(longlong **)(param_1 + 0x48) + 0x20))
                      (*(longlong **)(param_1 + 0x48),lVar5);
    iVar3 = (int)uVar4;
  }
  else {
    if (lVar5 < (longlong)(local_38 + uVar6)) goto LAB_140028aed;
    pauVar2 = *(undefined1 (**) [16])(param_1 + 0x110);
    FUN_1400d1de0(pauVar2,0,uVar6);
    uVar4 = (**(code **)(**(longlong **)(param_1 + 0x48) + 0x18))
                      (*(longlong **)(param_1 + 0x48),pauVar2,uVar1 & 0xffffffff,lVar5 - uVar6);
    iVar3 = (int)uVar4;
  }
  if (iVar3 != 0) {
    return uVar4;
  }
LAB_140028aed:
  *(uint *)(param_1 + 0x28) = param_2;
  return 0;
}

