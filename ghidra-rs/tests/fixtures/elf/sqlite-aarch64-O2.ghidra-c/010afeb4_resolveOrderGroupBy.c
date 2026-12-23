
undefined8 resolveOrderGroupBy(undefined8 *param_1,long param_2,int *param_3,char *param_4)

{
  undefined4 uVar1;
  byte bVar2;
  int iVar3;
  char *pcVar4;
  int *piVar5;
  undefined8 uVar6;
  ulong uVar7;
  byte *pbVar8;
  uint *puVar9;
  byte *pbVar10;
  byte *pbVar11;
  long lVar12;
  long lVar13;
  char *pcVar14;
  int iVar15;
  int *piVar16;
  int local_94;
  undefined8 local_90;
  code *pcStack_88;
  undefined8 uStack_80;
  undefined8 uStack_78;
  undefined8 local_70;
  long lStack_68;
  
  uVar6 = *param_1;
  if (*param_3 < 1) {
LAB_010b00d4:
    uVar6 = sqlite3ResolveOrderGroupBy(uVar6,param_2,param_3,param_4);
    return uVar6;
  }
  iVar15 = 0;
  piVar16 = param_3 + 2;
  uVar1 = **(undefined4 **)(param_2 + 0x20);
LAB_010aff54:
  pcVar14 = *(char **)piVar16;
  if (pcVar14 != (char *)0x0) {
    pcVar4 = pcVar14;
    do {
      while( true ) {
        if ((*(uint *)(pcVar4 + 4) & 0x41000) == 0) {
          if (*param_4 == 'G') goto LAB_010aff20;
          if (*pcVar4 != ';') goto LAB_010aff1c;
          puVar9 = *(uint **)(param_2 + 0x20);
          if ((int)*puVar9 < 1) goto LAB_010aff1c;
          pbVar8 = *(byte **)(pcVar4 + 8);
          uVar7 = 0;
          goto LAB_010b0070;
        }
        if ((*(uint *)(pcVar4 + 4) >> 0x12 & 1) == 0) break;
        pcVar4 = *(char **)(*(long *)(pcVar4 + 0x20) + 8);
        if (pcVar4 == (char *)0x0) goto LAB_010aff40;
      }
      pcVar4 = *(char **)(pcVar4 + 0x10);
    } while (pcVar4 != (char *)0x0);
  }
  goto LAB_010aff40;
LAB_010b0070:
  do {
    if ((*(byte *)((long)puVar9 + uVar7 * 0x18 + 0x19) & 3) == 0) {
      pbVar10 = *(byte **)(puVar9 + uVar7 * 6 + 4);
      if (pbVar10 == (byte *)0x0) {
        if (pbVar8 == (byte *)0x0) {
LAB_010b00c4:
          local_94 = (int)uVar7 + 1;
          if ((int)uVar7 < 0) goto LAB_010aff20;
          goto LAB_010aff3c;
        }
      }
      else if (pbVar8 != (byte *)0x0) {
        pbVar11 = pbVar8;
        do {
          bVar2 = *pbVar10;
          if (bVar2 == *pbVar11) {
            if (bVar2 == 0) goto LAB_010b00c4;
          }
          else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar11]) break;
          pbVar10 = pbVar10 + 1;
          pbVar11 = pbVar11 + 1;
        } while( true );
      }
    }
    uVar7 = uVar7 + 1;
  } while (uVar7 != *puVar9);
LAB_010aff1c:
  local_94 = 0;
LAB_010aff20:
  iVar3 = sqlite3ExprIsInteger(pcVar4,&local_94);
  if (iVar3 == 0) {
    *(undefined2 *)(piVar16 + 5) = 0;
    iVar3 = sqlite3ResolveExprNames(param_1,pcVar14);
    if (iVar3 != 0) {
      return 1;
    }
    piVar5 = *(int **)(param_2 + 0x20);
    if (0 < *piVar5) {
      lVar12 = 0;
      lVar13 = 8;
      do {
        iVar3 = sqlite3ExprCompare(0,pcVar14,*(undefined8 *)((long)piVar5 + lVar13),0xffffffff);
        if (iVar3 == 0) {
          if (*(long *)(param_2 + 0x70) != 0) {
            local_70 = 0;
            local_90 = 0;
            uStack_78 = 0;
            uStack_80 = 0;
            pcStack_88 = resolveRemoveWindowsCb;
            lStack_68 = param_2;
            walkExpr(&local_90,pcVar14);
          }
          *(short *)(piVar16 + 5) = (short)lVar12 + 1;
        }
        piVar5 = *(int **)(param_2 + 0x20);
        lVar12 = lVar12 + 1;
        lVar13 = lVar13 + 0x18;
      } while (lVar12 < *piVar5);
    }
  }
  else {
    if (local_94 - 0x10000U < 0xffff0001) {
      sqlite3ErrorMsg(uVar6,"%r %s BY term out of range - should be between 1 and %d",iVar15 + 1,
                      param_4,uVar1);
      return 1;
    }
LAB_010aff3c:
    *(short *)(piVar16 + 5) = (short)local_94;
  }
LAB_010aff40:
  iVar15 = iVar15 + 1;
  piVar16 = piVar16 + 6;
  if (*param_3 <= iVar15) goto LAB_010b00d4;
  goto LAB_010aff54;
}

