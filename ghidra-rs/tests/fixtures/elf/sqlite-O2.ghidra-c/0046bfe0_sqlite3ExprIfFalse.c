
void sqlite3ExprIfFalse(long param_1,byte *param_2,undefined4 param_3,uint param_4)

{
  char *pcVar1;
  long lVar2;
  undefined8 uVar3;
  code *pcVar4;
  byte bVar5;
  char cVar6;
  undefined4 uVar7;
  int iVar8;
  undefined4 uVar9;
  byte *pbVar10;
  int iVar11;
  long lVar12;
  byte bVar13;
  long in_FS_OFFSET;
  int local_28;
  int local_24;
  long local_20;
  
  lVar12 = *(long *)(param_1 + 0x10);
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
LAB_0046c009:
  while( true ) {
    local_28 = 0;
    local_24 = 0;
    if ((param_2 == (byte *)0x0) || (lVar12 == 0)) goto LAB_0046c170;
    bVar13 = *param_2;
    if (bVar13 < 0x3a) break;
    if (bVar13 == 0xaa) {
      bVar5 = 0x35;
      param_4 = 0x80;
      goto switchD_0046c06a_caseD_34;
    }
    if (bVar13 != 0xae) goto switchD_0046c06a_caseD_14;
    lVar2 = *(long *)(param_2 + 0x18);
    while( true ) {
      if (lVar2 == 0) {
                    /* WARNING: Does not return */
        pcVar4 = (code *)invalidInstructionException();
        (*pcVar4)();
      }
      if ((*(byte *)(lVar2 + 5) & 0x10) == 0) break;
      lVar2 = *(long *)(lVar2 + 0x10);
    }
    pbVar10 = param_2 + 2;
    param_2 = *(byte **)(param_2 + 0x10);
    param_4 = (uint)(*pbVar10 != 0xaa) << 4;
    if ((*pbVar10 == 0xaa) == (*(char *)(*(long *)(lVar2 + 8) + 4) == '\0')) {
      if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
LAB_0046c2b5:
        sqlite3ExprIfTrue(param_1,param_2,param_3,param_4);
        return;
      }
LAB_0046c526:
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
  }
  if (bVar13 < 0x13) goto switchD_0046c06a_caseD_14;
  bVar5 = bVar13 ^ 1;
  switch(bVar13) {
  case 0x13:
    if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) goto LAB_0046c526;
    param_2 = *(byte **)(param_2 + 0x10);
    goto LAB_0046c2b5;
  default:
    goto switchD_0046c06a_caseD_14;
  case 0x2b:
  case 0x2c:
    pbVar10 = (byte *)sqlite3ExprSimplifiedAndOr(param_2);
    if (param_2 != pbVar10) {
      lVar12 = *(long *)(param_1 + 0x10);
      param_2 = pbVar10;
      goto LAB_0046c009;
    }
    uVar3 = *(undefined8 *)(param_2 + 0x10);
    if (bVar13 == 0x2c) {
      sqlite3ExprIfFalse(param_1,uVar3,param_3,param_4);
      param_2 = *(byte **)(param_2 + 0x18);
      lVar12 = *(long *)(param_1 + 0x10);
      goto LAB_0046c009;
    }
    iVar8 = *(int *)(param_1 + 0x44);
    *(int *)(param_1 + 0x44) = iVar8 + -1;
    sqlite3ExprIfTrue(param_1,uVar3,iVar8 + -1,param_4 ^ 0x10);
    sqlite3ExprIfFalse(param_1,*(undefined8 *)(param_2 + 0x18),param_3,param_4);
    lVar2 = *(long *)(lVar12 + 0x18);
    iVar11 = *(int *)(lVar2 + 0x44) + *(int *)(lVar2 + 0x48);
    break;
  case 0x2d:
    bVar5 = 0x34;
    param_4 = 0x80;
  case 0x34:
  case 0x35:
  case 0x36:
  case 0x37:
  case 0x38:
  case 0x39:
switchD_0046c06a_caseD_34:
    pcVar1 = *(char **)(param_2 + 0x10);
    cVar6 = *pcVar1;
    if (cVar6 == -0x51) {
      cVar6 = pcVar1[2];
    }
    if (cVar6 != -0x50) {
      if (cVar6 == -0x77) {
        iVar8 = **(int **)(*(long *)(pcVar1 + 0x20) + 0x20);
        goto LAB_0046c19a;
      }
LAB_0046c09b:
      uVar9 = sqlite3ExprCodeTemp(param_1,pcVar1,&local_28);
      uVar7 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(param_2 + 0x18),&local_24);
      if (*(int *)(param_1 + 0x30) == 0) {
        codeCompare_part_0_isra_0
                  (param_1,*(undefined8 *)(param_2 + 0x10),*(undefined8 *)(param_2 + 0x18),bVar5,
                   uVar9,uVar7,param_3,param_4,param_2[5] >> 1 & 1);
      }
      if (local_28 != 0) {
        bVar13 = *(byte *)(param_1 + 0x1f);
        if (7 < bVar13) goto LAB_0046c170;
        *(byte *)(param_1 + 0x1f) = bVar13 + 1;
        *(int *)(param_1 + 200 + (ulong)bVar13 * 4) = local_28;
      }
      if (local_24 != 0) {
        bVar13 = *(byte *)(param_1 + 0x1f);
        if (bVar13 < 8) {
          *(byte *)(param_1 + 0x1f) = bVar13 + 1;
          *(int *)(param_1 + 200 + (ulong)bVar13 * 4) = local_24;
        }
      }
      goto LAB_0046c170;
    }
    iVar8 = **(int **)(pcVar1 + 0x20);
LAB_0046c19a:
    if (iVar8 < 2) goto LAB_0046c09b;
switchD_0046c06a_caseD_14:
    if ((*(uint *)(param_2 + 4) & 0x20000001) == 0x20000000) {
      if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
        sqlite3VdbeGoto_isra_0(lVar12,param_3);
        return;
      }
      goto LAB_0046c526;
    }
    if ((*(uint *)(param_2 + 4) & 0x10000001) != 0x10000000) {
      uVar9 = sqlite3ExprCodeTemp(param_1,param_2,&local_28);
      sqlite3VdbeAddOp3(lVar12,0x14,uVar9,param_3,param_4 != 0);
LAB_0046c20f:
      if (local_28 != 0) {
        bVar13 = *(byte *)(param_1 + 0x1f);
        if (bVar13 < 8) {
          *(byte *)(param_1 + 0x1f) = bVar13 + 1;
          *(int *)(param_1 + 200 + (ulong)bVar13 * 4) = local_28;
        }
      }
    }
    goto LAB_0046c170;
  case 0x30:
    if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
      exprCodeBetween(param_1,param_2,param_3,sqlite3ExprIfFalse);
      return;
    }
    goto LAB_0046c526;
  case 0x31:
    if (param_4 != 0) {
      if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
        sqlite3ExprCodeIN(param_1,param_2,param_3,param_3);
        return;
      }
      goto LAB_0046c526;
    }
    iVar8 = *(int *)(param_1 + 0x44);
    *(int *)(param_1 + 0x44) = iVar8 + -1;
    sqlite3ExprCodeIN(param_1,param_2,param_3);
    lVar2 = *(long *)(lVar12 + 0x18);
    iVar11 = *(int *)(lVar2 + 0x44) + *(int *)(lVar2 + 0x48);
    break;
  case 0x32:
  case 0x33:
    uVar9 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(param_2 + 0x10),&local_28);
    sqlite3VdbeAddOp3(lVar12,bVar5,uVar9,param_3,0);
    goto LAB_0046c20f;
  }
  if (iVar11 < 0) {
    if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
      resizeResolveLabel(lVar2,lVar12,-iVar8);
      return;
    }
    goto LAB_0046c526;
  }
  *(undefined4 *)(*(long *)(lVar2 + 0x50) + (long)-iVar8 * 4) = *(undefined4 *)(lVar12 + 0x98);
LAB_0046c170:
  if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
  goto LAB_0046c526;
}

