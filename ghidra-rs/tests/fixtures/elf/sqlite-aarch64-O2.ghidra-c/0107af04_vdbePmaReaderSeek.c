
/* WARNING: Removing unreachable block (ram,0x0107afe4) */

ulong vdbePmaReaderSeek(long param_1,long *param_2,long *param_3,long param_4)

{
  int iVar1;
  undefined8 *puVar2;
  long lVar3;
  int iVar4;
  uint uVar5;
  long lVar6;
  long lVar7;
  ulong uVar8;
  long lVar9;
  long *plVar10;
  
  if ((DAT_011186d8 != (code *)0x0) && (iVar4 = (*DAT_011186d8)(0xc9), iVar4 != 0)) {
    return 0x10a;
  }
  plVar10 = param_2 + 8;
  if (*plVar10 != 0) {
    (**(code **)(*(long *)param_2[3] + 0x90))((long *)param_2[3],0);
    param_2[8] = 0;
  }
  puVar2 = (undefined8 *)*param_3;
  lVar6 = param_3[1];
  lVar7 = *(long *)(*(long *)(param_1 + 0x10) + 0x20);
  *param_2 = param_4;
  param_2[1] = lVar6;
  iVar4 = *(int *)(lVar7 + 0xb8);
  param_2[3] = (long)puVar2;
  if ((lVar6 <= iVar4) && (2 < *(int *)*puVar2)) {
    uVar5 = (**(code **)((int *)*puVar2 + 0x22))(puVar2,0,lVar6,plVar10);
    if (uVar5 != 0) {
      return (ulong)uVar5;
    }
    if (*plVar10 != 0) {
      return 0;
    }
  }
  lVar6 = param_2[6];
  lVar7 = *param_2;
  iVar4 = *(int *)(*(long *)(param_1 + 0x10) + 0xc);
  lVar9 = (long)iVar4;
  if (lVar6 == 0) {
    lVar6 = sqlite3Malloc(lVar9);
    param_2[6] = lVar6;
    uVar5 = 7;
    if (lVar6 != 0) {
      uVar5 = 0;
    }
    uVar8 = (ulong)uVar5;
    *(int *)(param_2 + 7) = iVar4;
    if (uVar5 != 0) {
      return uVar8;
    }
  }
  else {
    uVar8 = 0;
  }
  lVar3 = 0;
  if (lVar9 != 0) {
    lVar3 = lVar7 / lVar9;
  }
  lVar7 = lVar7 - lVar3 * lVar9;
  if (lVar7 == 0) {
    return uVar8;
  }
  iVar4 = iVar4 - (int)lVar7;
  iVar1 = (int)param_2[1] - (int)*param_2;
  if (*param_2 + (long)iVar4 <= param_2[1]) {
    iVar1 = iVar4;
  }
                    /* WARNING: Could not recover jumptable at 0x0107b050. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  uVar8 = (**(code **)(*(long *)param_2[3] + 0x10))((long *)param_2[3],lVar6 + lVar7,iVar1);
  return uVar8;
}

