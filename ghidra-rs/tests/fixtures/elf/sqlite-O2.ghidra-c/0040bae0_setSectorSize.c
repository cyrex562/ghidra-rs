
void setSectorSize(long param_1)

{
  int iVar1;
  int iVar2;
  undefined4 uVar3;
  ulong uVar4;
  long lVar5;
  
  if (*(char *)(param_1 + 0x10) == '\0') {
    lVar5 = 0;
    if (**(long **)(param_1 + 0x48) != 0) {
      uVar4 = (**(code **)(**(long **)(param_1 + 0x48) + 0x60))();
      if ((uVar4 & 0x1000) != 0) goto LAB_0040bb30;
      lVar5 = **(long **)(param_1 + 0x48);
    }
    if (*(code **)(lVar5 + 0x58) != (code *)0x0) {
      iVar1 = (**(code **)(lVar5 + 0x58))();
      iVar2 = 0x10000;
      if (iVar1 < 0x10001) {
        iVar2 = iVar1;
      }
      if (iVar1 < 0x20) {
        iVar2 = 0x200;
      }
      *(int *)(param_1 + 0xb8) = iVar2;
      return;
    }
    uVar3 = 0x1000;
  }
  else {
LAB_0040bb30:
    uVar3 = 0x200;
  }
  *(undefined4 *)(param_1 + 0xb8) = uVar3;
  return;
}

