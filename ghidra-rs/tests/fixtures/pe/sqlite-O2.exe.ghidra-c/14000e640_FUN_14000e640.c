
int FUN_14000e640(undefined8 *param_1,uint param_2)

{
  longlong *plVar1;
  ulonglong uVar2;
  int iVar3;
  uint uVar4;
  ulonglong *puVar5;
  
  puVar5 = &DAT_1400fff00;
  if (param_1 != (undefined8 *)0x0) {
    if ((param_1[0x15] == 0) || (*(ushort *)(param_1 + 0x19) <= param_2)) {
      plVar1 = (longlong *)*param_1;
      *(undefined4 *)(plVar1 + 10) = 0x19;
      FUN_140020a40(plVar1,0x19);
    }
    else {
      puVar5 = (ulonglong *)(param_1[0x15] + (ulonglong)param_2 * 0x38);
    }
  }
  uVar2 = puVar5[1];
  if (((uVar2 & 2) == 0) || (*(char *)((longlong)puVar5 + 10) != '\x01')) {
    if ((uVar2 & 0x10) == 0) {
      iVar3 = 0;
      if ((uVar2 & 1) == 0) {
        iVar3 = FUN_1400330e0(puVar5,1);
      }
    }
    else {
      iVar3 = *(int *)((longlong)puVar5 + 0xc);
      if ((uVar2 & 0x4000) != 0) {
        iVar3 = iVar3 + (int)*puVar5;
      }
    }
  }
  else {
    iVar3 = *(int *)((longlong)puVar5 + 0xc);
  }
  if (param_1 != (undefined8 *)0x0) {
    if ((*(uint *)(param_1 + 7) != 0) || (uVar4 = 0, *(char *)((longlong)*param_1 + 99) != '\0')) {
      uVar4 = FUN_1400303b0((longlong *)*param_1,*(uint *)(param_1 + 7));
    }
    *(uint *)(param_1 + 7) = uVar4;
  }
  return iVar3;
}

