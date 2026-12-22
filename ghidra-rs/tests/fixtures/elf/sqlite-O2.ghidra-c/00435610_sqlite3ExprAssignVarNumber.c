
void sqlite3ExprAssignVarNumber(long *param_1,long param_2,int param_3)

{
  char *__src;
  long lVar1;
  short sVar2;
  int iVar3;
  int iVar4;
  long lVar5;
  void *pvVar6;
  int *piVar7;
  long lVar8;
  int *piVar9;
  long lVar10;
  int iVar11;
  ulong uVar12;
  long in_FS_OFFSET;
  long local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 != 0) {
    __src = *(char **)(param_2 + 8);
    lVar1 = *param_1;
    if (__src[1] == '\0') {
      iVar3 = *(int *)(lVar1 + 0xac);
      sVar2 = (short)param_1[0x21] + 1;
      *(short *)(param_1 + 0x21) = sVar2;
      iVar11 = (int)sVar2;
    }
    else {
      if (*__src == '?') {
        if (param_3 == 2) {
          local_48 = (long)(__src[1] + -0x30);
LAB_004356ec:
          iVar3 = *(int *)(lVar1 + 0xac);
          if ((0 < local_48) && (local_48 <= iVar3)) {
            piVar9 = (int *)param_1[0x24];
            sVar2 = (short)local_48;
            iVar11 = (int)sVar2;
            if ((short)param_1[0x21] < sVar2) {
              *(short *)(param_1 + 0x21) = sVar2;
              goto LAB_0043572a;
            }
            if (piVar9 == (int *)0x0) {
              iVar3 = param_3 + 3;
              if (-1 < param_3) {
                iVar3 = param_3;
              }
              iVar3 = iVar3 >> 2;
              iVar4 = iVar3 + 3;
              goto LAB_00435950;
            }
            iVar4 = 2;
            do {
              if (piVar9[iVar4] == iVar11) goto LAB_00435668;
              iVar4 = iVar4 + piVar9[(long)iVar4 + 1];
            } while (iVar4 < piVar9[1]);
            iVar3 = param_3 + 3;
            if (-1 < param_3) {
              iVar3 = param_3;
            }
            iVar4 = (iVar3 >> 2) + 3;
            goto LAB_00435745;
          }
        }
        else {
          iVar3 = sqlite3Atoi64(__src + 1,&local_48,param_3 + -1,1);
          if (iVar3 == 0) goto LAB_004356ec;
          iVar3 = *(int *)(lVar1 + 0xac);
        }
        if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
          sqlite3ErrorMsg(param_1,"variable number must be between ?1 and ?%d",iVar3);
          return;
        }
        goto LAB_00435a0d;
      }
      piVar9 = (int *)param_1[0x24];
      sVar2 = sqlite3VListNameToNum(piVar9,__src,param_3);
      if (sVar2 != 0) {
        iVar3 = *(int *)(lVar1 + 0xac);
        iVar11 = (int)sVar2;
        goto LAB_00435668;
      }
      sVar2 = (short)param_1[0x21] + 1;
      *(short *)(param_1 + 0x21) = sVar2;
      iVar11 = (int)sVar2;
LAB_0043572a:
      iVar3 = param_3 + 3;
      if (-1 < param_3) {
        iVar3 = param_3;
      }
      iVar3 = iVar3 >> 2;
      iVar4 = iVar3 + 3;
      if (piVar9 == (int *)0x0) {
LAB_00435950:
        uVar12 = (ulong)(iVar3 + 0xdU);
        piVar7 = (int *)sqlite3DbRealloc(lVar1,0,(long)(int)(iVar3 + 0xdU) << 2);
        piVar9 = piVar7;
        if (piVar7 != (int *)0x0) {
          lVar10 = 0x10;
          lVar8 = 0xc;
          lVar5 = 8;
          piVar7[1] = 2;
          iVar3 = 2;
LAB_0043592c:
          *piVar7 = (int)uVar12;
          iVar3 = iVar3 + iVar4;
          goto LAB_00435765;
        }
      }
      else {
LAB_00435745:
        iVar3 = piVar9[1] + iVar4;
        if (*piVar9 < iVar3) {
          uVar12 = (long)iVar4 + (long)*piVar9 * 2;
          piVar7 = (int *)sqlite3DbRealloc(lVar1,piVar9,uVar12 * 4);
          if (piVar7 != (int *)0x0) {
            iVar3 = piVar7[1];
            lVar5 = (long)iVar3 * 4;
            lVar8 = lVar5 + 4;
            lVar10 = lVar5 + 8;
            goto LAB_0043592c;
          }
        }
        else {
          lVar5 = (long)piVar9[1] * 4;
          lVar8 = lVar5 + 4;
          lVar10 = lVar5 + 8;
          piVar7 = piVar9;
LAB_00435765:
          *(int *)((long)piVar7 + lVar5) = iVar11;
          *(int *)((long)piVar7 + lVar8) = iVar4;
          piVar7[1] = iVar3;
          pvVar6 = memcpy((void *)(lVar10 + (long)piVar7),__src,(long)param_3);
          *(undefined1 *)((long)pvVar6 + (long)param_3) = 0;
          piVar9 = piVar7;
        }
      }
      param_1[0x24] = (long)piVar9;
      iVar3 = *(int *)(lVar1 + 0xac);
    }
LAB_00435668:
    *(short *)(param_2 + 0x30) = sVar2;
    if (iVar3 < iVar11) {
      if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
        sqlite3ErrorMsg(param_1,"too many SQL variables");
        return;
      }
      goto LAB_00435a0d;
    }
  }
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_00435a0d:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

