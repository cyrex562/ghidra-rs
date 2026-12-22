
char * exprDup(undefined8 param_1,char *param_2,int param_3,undefined8 *param_4)

{
  undefined8 uVar1;
  size_t sVar2;
  char *pcVar3;
  char *pcVar4;
  int iVar5;
  long lVar6;
  ulong uVar7;
  long lVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  char *pcVar12;
  undefined8 *puVar13;
  uint uVar14;
  long in_FS_OFFSET;
  byte bVar15;
  char *local_38;
  long local_30;
  
  bVar15 = 0;
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_4 == (undefined8 *)0x0) {
    iVar5 = dupedExprSize(param_2,param_3);
    pcVar4 = (char *)sqlite3DbMallocRawNN(param_1,(long)iVar5);
    uVar11 = 0;
  }
  else {
    pcVar4 = (char *)*param_4;
    uVar11 = 0x8000000;
  }
  if (pcVar4 == (char *)0x0) goto LAB_00421533;
  uVar9 = *(uint *)(param_2 + 4);
  uVar14 = uVar9 & 0x400;
  if (param_3 == 0) {
    iVar5 = 0;
    if ((uVar14 == 0) && (*(char **)(param_2 + 8) != (char *)0x0)) {
      sVar2 = strlen(*(char **)(param_2 + 8));
      uVar1 = *(undefined8 *)(param_2 + 8);
      iVar5 = ((uint)sVar2 & 0x3fffffff) + 1;
      *(undefined8 *)pcVar4 = *(undefined8 *)param_2;
      *(undefined8 *)(pcVar4 + 8) = uVar1;
      if ((uVar9 & 0x4000) == 0) goto LAB_0042140d;
LAB_00421706:
      lVar8 = 0x38;
      lVar6 = 0x10;
LAB_00421710:
      pcVar3 = pcVar4 + lVar6;
      pcVar3[0] = '\0';
      pcVar3[1] = '\0';
      pcVar3[2] = '\0';
      pcVar3[3] = '\0';
      pcVar3[4] = '\0';
      pcVar3[5] = '\0';
      pcVar3[6] = '\0';
      pcVar3[7] = '\0';
      pcVar12 = pcVar3 + lVar8 + -8;
      pcVar12[0] = '\0';
      pcVar12[1] = '\0';
      pcVar12[2] = '\0';
      pcVar12[3] = '\0';
      pcVar12[4] = '\0';
      pcVar12[5] = '\0';
      pcVar12[6] = '\0';
      pcVar12[7] = '\0';
      puVar13 = (undefined8 *)((ulong)(pcVar3 + 8) & 0xfffffffffffffff8);
      for (uVar7 = (ulong)((uint)((int)lVar8 +
                                 ((int)pcVar3 -
                                 (int)(undefined8 *)((ulong)(pcVar3 + 8) & 0xfffffffffffffff8))) >>
                          3); uVar7 != 0; uVar7 = uVar7 - 1) {
        *puVar13 = 0;
        puVar13 = puVar13 + (ulong)bVar15 * -2 + 1;
      }
    }
    else {
      uVar1 = *(undefined8 *)(param_2 + 8);
      *(undefined8 *)pcVar4 = *(undefined8 *)param_2;
      *(undefined8 *)(pcVar4 + 8) = uVar1;
      if ((uVar9 & 0x4000) != 0) goto LAB_00421706;
LAB_0042140d:
      uVar1 = *(undefined8 *)(param_2 + 0x18);
      *(undefined8 *)(pcVar4 + 0x10) = *(undefined8 *)(param_2 + 0x10);
      *(undefined8 *)(pcVar4 + 0x18) = uVar1;
      if ((uVar9 & 0x2000) != 0) {
        uVar1 = *(undefined8 *)(param_2 + 0x24);
        lVar8 = 0x1c;
        lVar6 = 0x2c;
        *(undefined8 *)(pcVar4 + 0x1c) = *(undefined8 *)(param_2 + 0x1c);
        *(undefined8 *)(pcVar4 + 0x24) = uVar1;
        goto LAB_00421710;
      }
      uVar1 = *(undefined8 *)(param_2 + 0x28);
      *(undefined8 *)(pcVar4 + 0x20) = *(undefined8 *)(param_2 + 0x20);
      *(undefined8 *)(pcVar4 + 0x28) = uVar1;
      uVar1 = *(undefined8 *)(param_2 + 0x38);
      *(undefined8 *)(pcVar4 + 0x30) = *(undefined8 *)(param_2 + 0x30);
      *(undefined8 *)(pcVar4 + 0x38) = uVar1;
      *(undefined8 *)(pcVar4 + 0x40) = *(undefined8 *)(param_2 + 0x40);
    }
    uVar9 = 0;
    uVar14 = 0x48;
  }
  else {
    if ((*param_2 == -0x4f) || ((uVar9 & 0x1000000) != 0)) {
      if (uVar14 == 0) {
        uVar10 = 0x48;
        uVar14 = 0x48;
        uVar9 = 0;
        goto LAB_0042156f;
      }
      uVar9 = 0;
      uVar10 = 0x48;
      uVar14 = 0x48;
      iVar5 = 0;
    }
    else if ((*(long *)(param_2 + 0x10) == 0) && (*(long *)(param_2 + 0x20) == 0)) {
      uVar9 = 0x4000;
      if (uVar14 == 0) {
        uVar10 = 0x10;
        uVar14 = 0x10;
        uVar9 = 0x4000;
LAB_0042156f:
        iVar5 = 0;
        if (*(char **)(param_2 + 8) != (char *)0x0) {
          sVar2 = strlen(*(char **)(param_2 + 8));
          iVar5 = ((uint)sVar2 & 0x3fffffff) + 1;
          uVar10 = uVar14;
        }
      }
      else {
        uVar10 = 0x10;
        uVar14 = 0x10;
        iVar5 = 0;
      }
    }
    else {
      uVar9 = 0x2000;
      if (uVar14 == 0) {
        uVar10 = 0x2c;
        uVar14 = 0x2c;
        uVar9 = 0x2000;
        goto LAB_0042156f;
      }
      uVar14 = 0x2c;
      iVar5 = 0;
      uVar10 = 0x2c;
    }
    *(undefined8 *)pcVar4 = *(undefined8 *)param_2;
    *(undefined8 *)(pcVar4 + ((ulong)uVar10 - 8)) = *(undefined8 *)(param_2 + ((ulong)uVar10 - 8));
    lVar6 = (long)pcVar4 - (long)((ulong)(pcVar4 + 8) & 0xfffffffffffffff8);
    pcVar12 = param_2 + -lVar6;
    puVar13 = (undefined8 *)((ulong)(pcVar4 + 8) & 0xfffffffffffffff8);
    for (uVar7 = (ulong)((int)lVar6 + uVar10 >> 3); uVar7 != 0; uVar7 = uVar7 - 1) {
      *puVar13 = *(undefined8 *)pcVar12;
      pcVar12 = pcVar12 + ((ulong)bVar15 * -2 + 1) * 8;
      puVar13 = puVar13 + (ulong)bVar15 * -2 + 1;
    }
  }
  uVar9 = *(uint *)(pcVar4 + 4) & 0xf7fe9fff | uVar11 | uVar9;
  *(uint *)(pcVar4 + 4) = uVar9;
  if (iVar5 != 0) {
    *(char **)(pcVar4 + 8) = pcVar4 + (int)uVar14;
    memcpy(pcVar4 + (int)uVar14,*(void **)(param_2 + 8),(long)iVar5);
    uVar9 = *(uint *)(pcVar4 + 4);
  }
  uVar11 = *(uint *)(param_2 + 4);
  if (((uVar11 | uVar9) & 0x804000) == 0) {
    if ((uVar11 & 0x800) == 0) {
      uVar1 = sqlite3ExprListDup();
      uVar9 = *(uint *)(pcVar4 + 4);
      uVar11 = *(uint *)(param_2 + 4);
      *(undefined8 *)(pcVar4 + 0x20) = uVar1;
    }
    else {
      uVar1 = sqlite3SelectDup(param_1,*(undefined8 *)(param_2 + 0x20),param_3);
      uVar9 = *(uint *)(pcVar4 + 4);
      uVar11 = *(uint *)(param_2 + 4);
      *(undefined8 *)(pcVar4 + 0x20) = uVar1;
    }
  }
  if ((uVar9 & 0x1006000) == 0) {
    if ((uVar11 & 0x804000) == 0) {
      lVar6 = *(long *)(param_2 + 0x10);
      if ((*pcVar4 != -0x4f) && (lVar6 != 0)) {
        lVar6 = exprDup(param_1,lVar6,0,0);
      }
      *(long *)(pcVar4 + 0x10) = lVar6;
      uVar1 = 0;
      if (*(long *)(param_2 + 0x18) != 0) {
        uVar1 = exprDup(param_1,*(long *)(param_2 + 0x18),0,0);
      }
      *(undefined8 *)(pcVar4 + 0x18) = uVar1;
    }
  }
  else {
    iVar5 = 0x48;
    if ((((param_3 != 0) && (*param_2 != -0x4f)) && ((uVar11 & 0x1000000) == 0)) &&
       (iVar5 = 0x2c, *(long *)(param_2 + 0x10) == 0)) {
      iVar5 = (-(uint)(*(long *)(param_2 + 0x20) == 0) & 0xffffffe4) + 0x2c;
    }
    if (((uVar11 & 0x400) == 0) && (*(char **)(param_2 + 8) != (char *)0x0)) {
      sVar2 = strlen(*(char **)(param_2 + 8));
      iVar5 = iVar5 + 1 + ((uint)sVar2 & 0x3fffffff);
    }
    local_38 = pcVar4 + (int)(iVar5 + 7U & 0xfffffff8);
    if ((uVar9 & 0x804000) == 0) {
      uVar1 = 0;
      if (*(long *)(param_2 + 0x10) != 0) {
        uVar1 = exprDup(param_1,*(long *)(param_2 + 0x10),1,&local_38);
      }
      *(undefined8 *)(pcVar4 + 0x10) = uVar1;
      uVar1 = 0;
      if (*(long *)(param_2 + 0x18) != 0) {
        uVar1 = exprDup(param_1,*(long *)(param_2 + 0x18),1,&local_38);
      }
      *(undefined8 *)(pcVar4 + 0x18) = uVar1;
      uVar11 = *(uint *)(param_2 + 4);
    }
    if ((uVar11 & 0x1000000) != 0) {
      uVar1 = sqlite3WindowDup(param_1,pcVar4,*(undefined8 *)(param_2 + 0x40));
      *(undefined8 *)(pcVar4 + 0x40) = uVar1;
    }
    if (param_4 != (undefined8 *)0x0) {
      *param_4 = local_38;
    }
  }
LAB_00421533:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return pcVar4;
}

