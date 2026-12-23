
void FUN_140077480(longlong *param_1,longlong param_2,longlong param_3,int param_4)

{
  char cVar1;
  ushort uVar2;
  int iVar3;
  longlong *plVar4;
  int *piVar5;
  int iVar6;
  longlong lVar7;
  byte *pbVar8;
  ulonglong uVar9;
  undefined1 *puVar10;
  undefined1 uVar11;
  int iVar12;
  longlong lVar13;
  longlong lVar14;
  
  plVar4 = (longlong *)param_1[2];
  if ((int)param_1[8] < 1) {
    iVar6 = 0;
  }
  else {
    iVar12 = (int)param_1[8] + -1;
    iVar6 = (int)plVar4[0x13];
    if (iVar6 < *(int *)((longlong)plVar4 + 0x9c)) {
      lVar7 = (longlong)iVar6;
      *(int *)(plVar4 + 0x13) = iVar6 + 1;
      lVar14 = plVar4[0x12];
      *(undefined4 *)(lVar14 + lVar7 * 0x18) = 0x16;
      *(int *)(lVar14 + 4 + lVar7 * 0x18) = iVar12;
      *(undefined4 *)(lVar14 + 8 + lVar7 * 0x18) = 0;
      *(int *)(lVar14 + 0xc + lVar7 * 0x18) = param_4;
      *(undefined8 *)(lVar14 + 0x10 + lVar7 * 0x18) = 0;
    }
    else {
      iVar6 = FUN_1400535b0((longlong)plVar4,0x16,iVar12,0,param_4);
    }
  }
  uVar2 = *(ushort *)(param_3 + 0x10);
  if ((((uVar2 == 0) || (*(char *)(param_2 + 0x3f) != '\0')) ||
      (piVar5 = *(int **)(param_2 + 0x50), piVar5 == (int *)0x0)) || (*piVar5 < (int)(uint)uVar2)) {
    lVar14 = *param_1;
  }
  else {
    lVar14 = *param_1;
    if (*(char **)(piVar5 + (ulonglong)uVar2 * 8 + -6) != (char *)0x0) {
      pbVar8 = (byte *)FUN_14007fd20(lVar14,*(char **)(piVar5 + (ulonglong)uVar2 * 8 + -6),0,
                                     (undefined8 *)0x0);
      cVar1 = *(char *)(lVar14 + 99);
      goto joined_r0x00014007765d;
    }
  }
  pbVar8 = (byte *)0x0;
  cVar1 = *(char *)(lVar14 + 99);
joined_r0x00014007765d:
  if ((cVar1 == '\0') && (param_1[2] != 0)) {
    uVar9 = FUN_140074a40((ulonglong *)param_1,pbVar8,(ulonglong)(uint)param_4);
    iVar12 = (int)uVar9;
    if (iVar12 != param_4) {
      if ((pbVar8 == (byte *)0x0) || (uVar11 = 0x4e, (pbVar8[6] & 0x20) == 0)) {
        uVar11 = 0x4f;
      }
      lVar7 = param_1[2];
      iVar3 = *(int *)(lVar7 + 0x98);
      lVar13 = (longlong)iVar3;
      if (iVar3 < *(int *)(lVar7 + 0x9c)) {
        *(int *)(lVar7 + 0x98) = iVar3 + 1;
        lVar7 = *(longlong *)(lVar7 + 0x90);
        *(undefined1 *)(lVar7 + lVar13 * 0x18) = uVar11;
        *(undefined2 *)(lVar7 + 2 + lVar13 * 0x18) = 0;
        *(int *)(lVar7 + 4 + lVar13 * 0x18) = iVar12;
        *(int *)(lVar7 + 8 + lVar13 * 0x18) = param_4;
        *(undefined4 *)(lVar7 + 0xc + lVar13 * 0x18) = 0;
        *(undefined8 *)(lVar7 + 0x10 + lVar13 * 0x18) = 0;
        *(undefined1 *)(lVar7 + 1 + lVar13 * 0x18) = 0;
      }
      else {
        FUN_1400535b0(lVar7,uVar11,iVar12,param_4,0);
      }
    }
  }
  if (pbVar8 != (byte *)0x0) {
    FUN_14004fd70(lVar14,(char *)pbVar8);
  }
  if ('A' < *(char *)(param_3 + 0xc)) {
    iVar12 = (int)plVar4[0x13];
    if (iVar12 < *(int *)((longlong)plVar4 + 0x9c)) {
      lVar7 = (longlong)iVar12;
      *(int *)(plVar4 + 0x13) = iVar12 + 1;
      lVar14 = plVar4[0x12];
      *(undefined4 *)(lVar14 + lVar7 * 0x18) = 0x5e;
      *(int *)(lVar14 + 4 + lVar7 * 0x18) = param_4;
      *(undefined8 *)(lVar14 + 8 + lVar7 * 0x18) = 1;
      *(undefined8 *)(lVar14 + 0x10 + lVar7 * 0x18) = 0;
    }
    else {
      iVar12 = FUN_1400535b0((longlong)plVar4,0x5e,param_4,1,0);
    }
    if (*(char *)(*plVar4 + 99) == '\0') {
      if (iVar12 < 0) {
        iVar12 = (int)plVar4[0x13] + -1;
      }
      FUN_1400537b0(plVar4,(longlong)iVar12 * 0x18 + plVar4[0x12],(longlong *)(param_3 + 0xc),1);
    }
  }
  if (iVar6 != 0) {
    if (*(char *)(*plVar4 + 99) == '\0') {
      iVar12 = (int)plVar4[0x13] + -1;
      if (-1 < iVar6) {
        iVar12 = iVar6;
      }
      puVar10 = (undefined1 *)((longlong)iVar12 * 0x18 + plVar4[0x12]);
    }
    else {
      puVar10 = &DAT_14011eb68;
    }
    *(int *)(puVar10 + 8) = (int)plVar4[0x13];
  }
  return;
}

