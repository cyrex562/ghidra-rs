
/* WARNING: Removing unreachable block (ram,0x010947a4) */

void sqlite3ExprAssignVarNumber(long *param_1,long param_2,int param_3)

{
  uint uVar1;
  int iVar2;
  int iVar3;
  int *piVar4;
  ulong uVar5;
  ____const_u8 src;
  int *piVar6;
  short sVar7;
  long lVar8;
  int iVar9;
  long lVar10;
  long local_68;
  
  if (param_2 == 0) {
    return;
  }
  src = *(____const_u8 *)(param_2 + 8);
  lVar10 = *param_1;
  uVar5 = (ulong)src[1];
  if (uVar5 == 0) {
    sVar7 = (short)param_1[0x21] + 1;
    *(short *)(param_1 + 0x21) = sVar7;
    goto LAB_010949d4;
  }
  if (*src == 0x3f) {
    if (param_3 == 2) {
      local_68 = uVar5 - 0x30;
      iVar9 = *(int *)(lVar10 + 0xac);
    }
    else {
      iVar3 = sqlite3Atoi64(src + 1,&local_68,param_3 + -1,1);
      iVar9 = *(int *)(lVar10 + 0xac);
      if (iVar3 != 0) goto LAB_0109488c;
    }
    if ((local_68 < 1) || (iVar9 < local_68)) {
LAB_0109488c:
      sqlite3ErrorMsg(param_1,"variable number must be between ?1 and ?%d");
      return;
    }
    sVar7 = (short)local_68;
    if ((int)(short)param_1[0x21] < (int)sVar7) {
      piVar6 = (int *)param_1[0x24];
      *(short *)(param_1 + 0x21) = sVar7;
    }
    else {
      piVar6 = (int *)param_1[0x24];
      if (piVar6 != (int *)0x0) {
        iVar9 = 2;
        do {
          piVar4 = piVar6 + iVar9;
          if (*piVar4 == (int)sVar7) {
            if (piVar4 != (int *)0xfffffffffffffff8) goto LAB_010949d4;
            break;
          }
          iVar9 = piVar4[1] + iVar9;
        } while (iVar9 < piVar6[1]);
      }
    }
  }
  else {
    piVar6 = (int *)param_1[0x24];
    if (piVar6 != (int *)0x0) {
      iVar3 = piVar6[1];
      iVar9 = 2;
      do {
        piVar4 = piVar6 + iVar9;
        iVar2 = strncmp((char *)(piVar4 + 2),(char *)src,(long)param_3);
        if ((iVar2 == 0) && (*(char *)((long)(piVar4 + 2) + (long)param_3) == '\0')) {
          sVar7 = (short)*piVar4;
          if (sVar7 != 0) goto LAB_010949d4;
          break;
        }
        iVar9 = piVar4[1] + iVar9;
      } while (iVar9 < iVar3);
    }
    sVar7 = (short)param_1[0x21] + 1;
    *(short *)(param_1 + 0x21) = sVar7;
  }
  iVar9 = param_3 + 3;
  if (-1 < param_3) {
    iVar9 = param_3;
  }
  iVar3 = (iVar9 >> 2) + 3;
  if (piVar6 == (int *)0x0) {
    uVar1 = (iVar9 >> 2) + 0xd;
    piVar6 = (int *)sqlite3DbMallocRawNN
                              (lVar10,-(ulong)(uVar1 >> 0x1f) & 0xfffffffc00000000 |
                                      (ulong)uVar1 << 2);
    if (piVar6 != (int *)0x0) {
      lVar8 = (long)(int)uVar1;
      iVar9 = 2;
      piVar6[1] = 2;
      goto LAB_01094998;
    }
  }
  else {
    iVar9 = piVar6[1];
    iVar2 = iVar9 + iVar3;
    if (*piVar6 < iVar2) {
      lVar8 = (long)*piVar6 * 2 + (long)iVar3;
      if (piVar6 < *(int **)(lVar10 + 0x1e8)) {
        if (piVar6 < *(int **)(lVar10 + 0x1d8)) {
          if ((piVar6 < *(int **)(lVar10 + 0x1e0)) ||
             ((ulong)*(ushort *)(lVar10 + 0x19e) < (ulong)(lVar8 * 4))) goto LAB_01094980;
        }
        else if (0x80 < (ulong)(lVar8 * 4)) goto LAB_01094980;
      }
      else {
LAB_01094980:
        piVar4 = (int *)dbReallocFinish(lVar10,piVar6);
        if (piVar4 == (int *)0x0) goto LAB_010949cc;
        iVar9 = piVar4[1];
        piVar6 = piVar4;
      }
LAB_01094998:
      iVar2 = iVar9 + iVar3;
      *piVar6 = (int)lVar8;
    }
    piVar4 = piVar6 + iVar9;
    *piVar4 = (int)sVar7;
    piVar4[1] = iVar3;
    piVar6[1] = iVar2;
    memcpyFast((____u8)(piVar4 + 2),src,(long)param_3);
    *(u8 *)((long)(piVar4 + 2) + (long)param_3) = 0;
  }
LAB_010949cc:
  param_1[0x24] = (long)piVar6;
LAB_010949d4:
  iVar9 = *(int *)(lVar10 + 0xac);
  *(short *)(param_2 + 0x30) = sVar7;
  if (iVar9 < sVar7) {
    sqlite3ErrorMsg(param_1,"too many SQL variables");
    return;
  }
  return;
}

