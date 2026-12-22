
char sqlite3ExprCompare_part_0(undefined8 *param_1,char *param_2,char *param_3,int param_4)

{
  byte bVar1;
  ushort uVar2;
  char *__s1;
  long lVar3;
  undefined8 uVar4;
  char cVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  char cVar9;
  long lVar10;
  uint uVar11;
  long in_FS_OFFSET;
  long local_38;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  if ((((param_1 != (undefined8 *)0x0) && (*param_2 == -0x65)) &&
      (local_38 = 0, param_3 != (char *)0x0)) &&
     (valueFromExpr_constprop_0(*param_1,param_3,1,0x41,&local_38), local_38 != 0)) {
    uVar7 = *(uint *)(param_1[2] + 0x11c);
    uVar4 = param_1[0x25];
    uVar8 = uVar7 | 1 << ((int)*(short *)(param_2 + 0x30) - 1U & 0x1f);
    if (0x1f < *(short *)(param_2 + 0x30)) {
      uVar8 = uVar7 | 0x80000000;
    }
    *(uint *)(param_1[2] + 0x11c) = uVar8;
    lVar10 = sqlite3VdbeGetBoundValue_constprop_0(uVar4);
    if (lVar10 == 0) {
      if (local_38 != 0) {
        sqlite3ValueFree_part_0();
      }
      goto LAB_0043db02;
    }
    uVar2 = *(ushort *)(lVar10 + 8);
    if (((aType_70[uVar2 & 0x3f] == '\x03') &&
        (((~(uint)uVar2 & 0x202) != 0 || (*(char *)(lVar10 + 10) != '\x01')))) && ((uVar2 & 1) == 0)
       ) {
      valueToText(lVar10,1);
    }
    iVar6 = sqlite3MemCompare(lVar10,local_38,0);
    if (local_38 != 0) {
      sqlite3ValueFree_part_0();
    }
    sqlite3ValueFree_part_0();
    if (iVar6 != 0) goto LAB_0043db02;
    goto LAB_0043def4;
  }
LAB_0043db02:
  uVar7 = *(uint *)(param_2 + 4);
  uVar8 = *(uint *)(param_3 + 4);
  uVar11 = uVar7 | uVar8;
  if ((uVar11 & 0x400) == 0) {
    cVar5 = *param_2;
    cVar9 = *param_3;
    if (cVar5 != cVar9) {
      if ((cVar5 == 'p') && (*(long *)(param_2 + 0x10) != 0)) {
        iVar6 = sqlite3ExprCompare_part_0(param_1,*(long *)(param_2 + 0x10),param_3,param_4);
        if (iVar6 == 2) {
          cVar9 = *param_3;
          goto LAB_0043db65;
        }
      }
      else {
LAB_0043db65:
        if (((cVar9 != 'p') || (*(long *)(param_3 + 0x10) == 0)) ||
           (iVar6 = sqlite3ExprCompare_part_0(param_1,param_2,*(long *)(param_3 + 0x10),param_4),
           iVar6 == 2)) goto LAB_0043db6b;
      }
      cVar5 = '\x01';
      goto LAB_0043db30;
    }
    if (cVar5 == 'G') goto LAB_0043db65;
    __s1 = *(char **)(param_2 + 8);
    if (__s1 != (char *)0x0) {
      if ((cVar5 + 0x59U & 0xfb) == 0) {
        lVar10 = 0;
        do {
          bVar1 = __s1[lVar10];
          if (bVar1 == *(byte *)(*(long *)(param_3 + 8) + lVar10)) {
            if (bVar1 == 0) goto code_r0x0043dfeb;
          }
          else if (sqlite3UpperToLower[bVar1] !=
                   sqlite3UpperToLower[*(byte *)(*(long *)(param_3 + 8) + lVar10)])
          goto LAB_0043db6b;
          lVar10 = lVar10 + 1;
        } while( true );
      }
      if (cVar5 == 'x') goto LAB_0043def4;
      if (cVar5 == 'p') {
        iVar6 = sqlite3_stricmp(__s1);
      }
      else {
        if (((cVar5 + 0x5aU & 0xfd) == 0) || (*(char **)(param_3 + 8) == (char *)0x0))
        goto LAB_0043dc30;
        iVar6 = strcmp(__s1,*(char **)(param_3 + 8));
      }
      if (iVar6 != 0) goto LAB_0043db6b;
    }
LAB_0043dc30:
    if (((uVar8 ^ uVar7) & 0x202) == 0) {
      if ((uVar11 & 0x4000) != 0) goto LAB_0043def4;
      if ((uVar11 & 0x800) == 0) {
        if ((uVar11 & 8) == 0) {
          lVar10 = *(long *)(param_2 + 0x10);
          lVar3 = *(long *)(param_3 + 0x10);
          if ((lVar10 == 0) || (lVar3 == 0)) {
            if (lVar3 == lVar10) goto LAB_0043dcb1;
          }
          else {
            iVar6 = sqlite3ExprCompare_part_0(param_1,lVar10,lVar3,param_4);
            if (iVar6 == 0) goto LAB_0043dcb1;
          }
        }
        else {
LAB_0043dcb1:
          lVar10 = *(long *)(param_2 + 0x18);
          lVar3 = *(long *)(param_3 + 0x18);
          if ((lVar10 == 0) || (lVar3 == 0)) {
            if (lVar3 == lVar10) goto LAB_0043dcfa;
          }
          else {
            iVar6 = sqlite3ExprCompare_part_0(param_1,lVar10,lVar3,param_4);
            if (iVar6 == 0) {
LAB_0043dcfa:
              iVar6 = sqlite3ExprListCompare
                                (*(undefined8 *)(param_2 + 0x20),*(undefined8 *)(param_3 + 0x20),
                                 param_4);
              if (iVar6 == 0) {
                cVar5 = *param_2;
                if (((cVar5 != 't') && (cVar5 != -0x57)) && ((uVar11 & 0x2000) == 0)) {
                  if ((*(short *)(param_2 + 0x30) != *(short *)(param_3 + 0x30)) ||
                     ((param_2[2] != param_3[2] && (cVar5 == -0x52)))) goto LAB_0043db6b;
                  if (cVar5 != '1') {
                    cVar5 = (param_4 != *(int *)(param_2 + 0x2c) &&
                            *(int *)(param_3 + 0x2c) != *(int *)(param_2 + 0x2c)) * '\x02';
                    goto LAB_0043db30;
                  }
                }
LAB_0043def4:
                cVar5 = '\0';
                goto LAB_0043db30;
              }
            }
          }
        }
      }
    }
  }
  else if ((uVar8 & uVar7 & 0x400) != 0) {
    cVar5 = (*(int *)(param_2 + 8) != *(int *)(param_3 + 8)) * '\x02';
    goto LAB_0043db30;
  }
LAB_0043db6b:
  cVar5 = '\x02';
LAB_0043db30:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return cVar5;
code_r0x0043dfeb:
  if ((byte)((uVar7 & 0x1000000) >> 0x18) == ((byte)(uVar8 >> 0x18) & 1)) {
    if ((uVar7 & 0x1000000) != 0) {
      iVar6 = sqlite3WindowCompare
                        (param_1,*(undefined8 *)(param_2 + 0x40),*(undefined8 *)(param_3 + 0x40),1);
      if (iVar6 != 0) goto LAB_0043db6b;
      uVar7 = *(uint *)(param_2 + 4);
      uVar8 = *(uint *)(param_3 + 4);
    }
    goto LAB_0043dc30;
  }
  goto LAB_0043db6b;
}

