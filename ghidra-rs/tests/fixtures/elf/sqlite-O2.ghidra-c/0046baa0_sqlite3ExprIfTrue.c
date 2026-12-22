
void sqlite3ExprIfTrue(long param_1,byte *param_2,ulong param_3,uint param_4)

{
  uint uVar1;
  char *pcVar2;
  long lVar3;
  undefined8 uVar4;
  code *pcVar5;
  char cVar6;
  undefined4 uVar7;
  int iVar8;
  undefined4 uVar9;
  byte *pbVar10;
  ulong uVar11;
  int iVar12;
  long lVar13;
  byte bVar14;
  long in_FS_OFFSET;
  int local_28;
  int local_24;
  long local_20;
  
  param_3 = param_3 & 0xffffffff;
  lVar13 = *(long *)(param_1 + 0x10);
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
LAB_0046bac9:
  while( true ) {
    local_28 = 0;
    local_24 = 0;
    if ((param_2 == (byte *)0x0) || (lVar13 == 0)) goto LAB_0046bc30;
    bVar14 = *param_2;
    if (bVar14 < 0x3a) break;
    if (bVar14 == 0xaa) {
      bVar14 = 0x34;
      param_4 = 0x80;
      goto switchD_0046bb1f_caseD_34;
    }
    if (bVar14 != 0xae) goto switchD_0046bb1f_caseD_14;
    lVar3 = *(long *)(param_2 + 0x18);
    while( true ) {
      if (lVar3 == 0) {
                    /* WARNING: Does not return */
        pcVar5 = (code *)invalidInstructionException();
        (*pcVar5)();
      }
      if ((*(byte *)(lVar3 + 5) & 0x10) == 0) break;
      lVar3 = *(long *)(lVar3 + 0x10);
    }
    pbVar10 = param_2 + 2;
    param_2 = *(byte **)(param_2 + 0x10);
    param_4 = (uint)(*pbVar10 == 0xaa) << 4;
    if ((*pbVar10 == 0xaa) == (*(char *)(*(long *)(lVar3 + 8) + 4) == '\0')) {
      if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
LAB_0046bd86:
        sqlite3ExprIfFalse(param_1,param_2,param_3 & 0xffffffff,param_4);
        return;
      }
LAB_0046bfd1:
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
  }
  if (bVar14 < 0x13) goto switchD_0046bb1f_caseD_14;
  switch(bVar14) {
  case 0x13:
    if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) goto LAB_0046bfd1;
    param_2 = *(byte **)(param_2 + 0x10);
    goto LAB_0046bd86;
  default:
    goto switchD_0046bb1f_caseD_14;
  case 0x2b:
  case 0x2c:
    pbVar10 = (byte *)sqlite3ExprSimplifiedAndOr(param_2);
    if (param_2 != pbVar10) {
      lVar13 = *(long *)(param_1 + 0x10);
      param_2 = pbVar10;
      goto LAB_0046bac9;
    }
    uVar4 = *(undefined8 *)(param_2 + 0x10);
    if (bVar14 != 0x2c) {
      sqlite3ExprIfTrue(param_1,uVar4,param_3 & 0xffffffff,param_4);
      param_3 = param_3 & 0xffffffff;
      param_2 = *(byte **)(param_2 + 0x18);
      lVar13 = *(long *)(param_1 + 0x10);
      goto LAB_0046bac9;
    }
    iVar8 = *(int *)(param_1 + 0x44);
    *(int *)(param_1 + 0x44) = iVar8 + -1;
    sqlite3ExprIfFalse(param_1,uVar4,iVar8 + -1,param_4 ^ 0x10);
    sqlite3ExprIfTrue(param_1,*(undefined8 *)(param_2 + 0x18),param_3 & 0xffffffff,param_4);
    lVar3 = *(long *)(lVar13 + 0x18);
    iVar12 = *(int *)(lVar3 + 0x44) + *(int *)(lVar3 + 0x48);
    break;
  case 0x2d:
    bVar14 = 0x35;
    param_4 = 0x80;
  case 0x34:
  case 0x35:
  case 0x36:
  case 0x37:
  case 0x38:
  case 0x39:
switchD_0046bb1f_caseD_34:
    pcVar2 = *(char **)(param_2 + 0x10);
    cVar6 = *pcVar2;
    if (cVar6 == -0x51) {
      cVar6 = pcVar2[2];
    }
    if (cVar6 != -0x50) {
      if (cVar6 == -0x77) {
        iVar8 = **(int **)(*(long *)(pcVar2 + 0x20) + 0x20);
        goto LAB_0046bc5a;
      }
LAB_0046bb53:
      uVar9 = sqlite3ExprCodeTemp(param_1,pcVar2,&local_28);
      uVar7 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(param_2 + 0x18),&local_24);
      if (*(int *)(param_1 + 0x30) == 0) {
        codeCompare_part_0_isra_0
                  (param_1,*(undefined8 *)(param_2 + 0x10),*(undefined8 *)(param_2 + 0x18),bVar14,
                   uVar9,uVar7,param_3 & 0xffffffff,param_4,param_2[5] >> 1 & 1);
      }
      if (local_28 != 0) {
        bVar14 = *(byte *)(param_1 + 0x1f);
        if (7 < bVar14) goto LAB_0046bc30;
        *(byte *)(param_1 + 0x1f) = bVar14 + 1;
        *(int *)(param_1 + 200 + (ulong)bVar14 * 4) = local_28;
      }
      if (local_24 != 0) {
        bVar14 = *(byte *)(param_1 + 0x1f);
        if (bVar14 < 8) {
          *(byte *)(param_1 + 0x1f) = bVar14 + 1;
          *(int *)(param_1 + 200 + (ulong)bVar14 * 4) = local_24;
        }
      }
      goto LAB_0046bc30;
    }
    iVar8 = **(int **)(pcVar2 + 0x20);
LAB_0046bc5a:
    if (iVar8 < 2) goto LAB_0046bb53;
switchD_0046bb1f_caseD_14:
    if ((*(uint *)(param_2 + 4) & 0x10000001) == 0x10000000) {
      if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
        sqlite3VdbeGoto_isra_0(lVar13,param_3 & 0xffffffff);
        return;
      }
      goto LAB_0046bfd1;
    }
    if ((*(uint *)(param_2 + 4) & 0x20000001) != 0x20000000) {
      uVar9 = sqlite3ExprCodeTemp(param_1,param_2,&local_28);
      sqlite3VdbeAddOp3(lVar13,0x12,uVar9,param_3 & 0xffffffff,param_4 != 0);
LAB_0046bcd6:
      if (local_28 != 0) {
        bVar14 = *(byte *)(param_1 + 0x1f);
        if (bVar14 < 8) {
          *(byte *)(param_1 + 0x1f) = bVar14 + 1;
          *(int *)(param_1 + 200 + (ulong)bVar14 * 4) = local_28;
        }
      }
    }
    goto LAB_0046bc30;
  case 0x30:
    if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
      exprCodeBetween(param_1,param_2,param_3 & 0xffffffff,sqlite3ExprIfTrue);
      return;
    }
    goto LAB_0046bfd1;
  case 0x31:
    iVar8 = *(int *)(param_1 + 0x44);
    uVar11 = param_3 & 0xffffffff;
    uVar1 = iVar8 - 1;
    *(uint *)(param_1 + 0x44) = uVar1;
    if (param_4 == 0) {
      uVar11 = (ulong)uVar1;
    }
    sqlite3ExprCodeIN(param_1,param_2,uVar1,uVar11);
    sqlite3VdbeGoto_isra_0(lVar13,param_3 & 0xffffffff);
    lVar3 = *(long *)(lVar13 + 0x18);
    iVar12 = *(int *)(lVar3 + 0x44) + *(int *)(lVar3 + 0x48);
    break;
  case 0x32:
  case 0x33:
    uVar9 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(param_2 + 0x10),&local_28);
    sqlite3VdbeAddOp3(lVar13,bVar14,uVar9,param_3 & 0xffffffff,0);
    goto LAB_0046bcd6;
  }
  if (iVar12 < 0) {
    if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
      resizeResolveLabel(lVar3,lVar13,-iVar8);
      return;
    }
    goto LAB_0046bfd1;
  }
  *(undefined4 *)(*(long *)(lVar3 + 0x50) + (long)-iVar8 * 4) = *(undefined4 *)(lVar13 + 0x98);
LAB_0046bc30:
  if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
  goto LAB_0046bfd1;
}

