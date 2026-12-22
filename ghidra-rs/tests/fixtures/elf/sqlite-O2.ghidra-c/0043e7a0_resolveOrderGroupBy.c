
undefined8 resolveOrderGroupBy(undefined8 *param_1,long param_2,int *param_3,char *param_4)

{
  byte bVar1;
  undefined4 uVar2;
  char *pcVar3;
  char *pcVar4;
  long lVar5;
  int iVar6;
  int iVar7;
  undefined8 uVar8;
  long lVar9;
  int *piVar10;
  int *piVar11;
  long *plVar12;
  int iVar13;
  long in_FS_OFFSET;
  int local_7c;
  undefined1 local_78 [16];
  undefined1 local_68 [16];
  undefined8 local_58;
  long local_50;
  long local_40;
  
  uVar8 = *param_1;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (*param_3 < 1) {
LAB_0043e899:
    if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
      uVar8 = sqlite3ResolveOrderGroupBy(uVar8,param_2,param_3,param_4);
      return uVar8;
    }
LAB_0043ea9e:
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  piVar11 = param_3 + 2;
  iVar13 = 0;
  uVar2 = **(undefined4 **)(param_2 + 0x20);
LAB_0043e802:
  pcVar3 = *(char **)piVar11;
  pcVar4 = pcVar3;
  while (pcVar4 != (char *)0x0) {
    if ((*(uint *)(pcVar4 + 4) & 0x41000) == 0) {
      if (*param_4 == 'G') goto LAB_0043e852;
      if (*pcVar4 != ';') goto LAB_0043e84a;
      piVar10 = *(int **)(param_2 + 0x20);
      if (*piVar10 < 1) goto LAB_0043e84a;
      lVar5 = *(long *)(pcVar4 + 8);
      plVar12 = (long *)(piVar10 + 4);
      local_7c = 0;
      goto LAB_0043e971;
    }
    if ((*(uint *)(pcVar4 + 4) & 0x40000) == 0) {
      pcVar4 = *(char **)(pcVar4 + 0x10);
    }
    else {
      pcVar4 = *(char **)(*(long *)(pcVar4 + 0x20) + 8);
    }
  }
  goto LAB_0043e877;
LAB_0043e971:
  do {
    if ((*(byte *)((long)piVar10 + (long)local_7c * 0x18 + 0x19) & 3) == 0) {
      if (*plVar12 == 0) {
        if (lVar5 == 0) {
          local_7c = local_7c + 1;
          *(short *)(piVar11 + 5) = (short)local_7c;
          goto LAB_0043e877;
        }
      }
      else if (lVar5 != 0) {
        lVar9 = 0;
        do {
          bVar1 = *(byte *)(*plVar12 + lVar9);
          if (bVar1 == *(byte *)(lVar5 + lVar9)) {
            if (bVar1 == 0) {
              local_7c = local_7c + 1;
              *(short *)(piVar11 + 5) = (short)local_7c;
              goto LAB_0043e877;
            }
          }
          else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(lVar5 + lVar9)])
          break;
          lVar9 = lVar9 + 1;
        } while( true );
      }
    }
    local_7c = local_7c + 1;
    plVar12 = plVar12 + 3;
  } while (local_7c != *piVar10);
LAB_0043e84a:
  local_7c = 0;
LAB_0043e852:
  iVar6 = sqlite3ExprIsInteger(pcVar4,&local_7c);
  if (iVar6 == 0) {
    *(undefined2 *)(piVar11 + 5) = 0;
    iVar6 = sqlite3ResolveExprNames(param_1,pcVar3);
    if (iVar6 != 0) goto LAB_0043e8f1;
    piVar10 = *(int **)(param_2 + 0x20);
    iVar6 = 0;
    if (0 < *piVar10) {
      do {
        if (*(long *)(piVar10 + (long)iVar6 * 6 + 2) != 0) {
          iVar7 = sqlite3ExprCompare_part_0(0,pcVar3,*(long *)(piVar10 + (long)iVar6 * 6 + 2));
          if (iVar7 == 0) {
            if (*(long *)(param_2 + 0x70) != 0) {
              local_58 = 0;
              local_78 = ZEXT816(0x40a5d0) << 0x40;
              local_68 = (undefined1  [16])0x0;
              local_50 = param_2;
              walkExpr(local_78,pcVar3);
            }
            *(short *)(piVar11 + 5) = (short)iVar6 + 1;
          }
          piVar10 = *(int **)(param_2 + 0x20);
        }
        iVar6 = iVar6 + 1;
      } while (iVar6 < *piVar10);
    }
  }
  else {
    if (0xfffe < local_7c - 1U) {
      sqlite3ErrorMsg(uVar8,"%r %s BY term out of range - should be between 1 and %d",iVar13 + 1,
                      param_4,uVar2);
LAB_0043e8f1:
      if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
        return 1;
      }
      goto LAB_0043ea9e;
    }
    *(short *)(piVar11 + 5) = (short)local_7c;
  }
LAB_0043e877:
  iVar13 = iVar13 + 1;
  piVar11 = piVar11 + 6;
  if (*param_3 <= iVar13) goto LAB_0043e899;
  goto LAB_0043e802;
}

