
void FUN_1400689e0(longlong *param_1,longlong param_2,undefined8 param_3)

{
  ulonglong uVar1;
  char *_Str2;
  int iVar2;
  int iVar3;
  ulonglong uVar4;
  int *piVar5;
  int *piVar6;
  longlong lVar7;
  int iVar8;
  longlong lVar9;
  int iVar10;
  short sVar11;
  uint uVar12;
  bool bVar13;
  ulonglong local_68;
  longlong local_60;
  longlong *local_58;
  longlong local_50;
  undefined8 local_48;
  
  if (param_2 == 0) {
    return;
  }
  lVar7 = *param_1;
  _Str2 = *(char **)(param_2 + 8);
  local_60 = lVar7;
  local_58 = param_1;
  local_50 = param_2;
  if ((longlong)_Str2[1] == 0) {
    uVar12 = (int)param_1[0x21] + 1;
    uVar4 = (ulonglong)uVar12;
    *(short *)(param_1 + 0x21) = (short)uVar12;
    goto LAB_140068ca9;
  }
  iVar8 = (int)param_3;
  local_48 = param_3;
  if (*_Str2 == '?') {
    if (iVar8 == 2) {
      bVar13 = false;
      uVar4 = (longlong)_Str2[1] - 0x30;
    }
    else {
      uVar4 = FUN_1400341c0((byte *)(_Str2 + 1),(longlong *)&local_68,iVar8 - 1,1);
      bVar13 = (int)uVar4 != 0;
      uVar4 = local_68;
    }
    if (((bVar13) || ((longlong)uVar4 < 1)) || ((longlong)*(int *)(lVar7 + 0xac) < (longlong)uVar4))
    {
      FUN_1400117e0(param_1);
      return;
    }
    sVar11 = (short)uVar4;
    if ((short)param_1[0x21] < sVar11) {
      *(short *)(param_1 + 0x21) = sVar11;
      piVar5 = (int *)param_1[0x24];
    }
    else {
      piVar5 = (int *)param_1[0x24];
      if (piVar5 == (int *)0x0) {
        piVar5 = (int *)0x0;
      }
      else {
        iVar8 = 2;
        do {
          if (piVar5[iVar8] == (int)sVar11) {
            if (piVar5 + iVar8 != (int *)0xfffffffffffffff8) goto LAB_140068ca9;
            break;
          }
          iVar8 = iVar8 + (piVar5 + iVar8)[1];
        } while (iVar8 < piVar5[1]);
      }
    }
  }
  else {
    piVar5 = (int *)param_1[0x24];
    if (piVar5 != (int *)0x0) {
      iVar2 = piVar5[1];
      iVar10 = 2;
      do {
        iVar3 = strncmp((char *)(piVar5 + (longlong)iVar10 + 2),_Str2,(longlong)iVar8);
        if ((iVar3 == 0) &&
           (*(char *)((longlong)(piVar5 + (longlong)iVar10 + 2) + (longlong)iVar8) == '\0')) {
          uVar12 = piVar5[iVar10];
          uVar4 = (ulonglong)uVar12;
          if ((uVar12 & 0xffff) != 0) goto LAB_140068ca9;
          break;
        }
        iVar10 = iVar10 + (piVar5 + iVar10)[1];
      } while (iVar10 < iVar2);
    }
    uVar12 = (int)local_58[0x21] + 1;
    uVar4 = (ulonglong)uVar12;
    *(short *)(local_58 + 0x21) = (short)uVar12;
    param_1 = local_58;
    param_3 = local_48;
    lVar7 = local_60;
  }
  iVar8 = (int)param_3;
  iVar2 = iVar8 + 3;
  if (-1 < iVar8) {
    iVar2 = iVar8;
  }
  iVar2 = iVar2 >> 2;
  iVar10 = iVar2 + 3;
  if (piVar5 == (int *)0x0) {
    piVar5 = (int *)FUN_14001cfd0(lVar7,(longlong)iVar2 * 4 + 0x34);
    if (piVar5 != (int *)0x0) {
      lVar9 = (longlong)iVar2 + 0xd;
      piVar5[1] = 2;
      iVar2 = 2;
      goto LAB_140068c66;
    }
    piVar5 = (int *)0x0;
  }
  else {
    iVar2 = piVar5[1];
    iVar3 = iVar2 + iVar10;
    if (*piVar5 < iVar3) {
      lVar9 = (longlong)iVar10 + (longlong)*piVar5 * 2;
      uVar1 = lVar9 * 4;
      if (piVar5 < *(int **)(lVar7 + 0x1f0)) {
        if (piVar5 < *(int **)(lVar7 + 0x1e0)) {
          if ((piVar5 < *(int **)(lVar7 + 0x1e8)) || (*(ushort *)(lVar7 + 0x1a6) < uVar1))
          goto LAB_140068c50;
        }
        else if (0x80 < uVar1) goto LAB_140068c50;
      }
      else {
LAB_140068c50:
        piVar6 = (int *)FUN_14001d080(lVar7,(undefined8 *)piVar5,uVar1);
        if (piVar6 == (int *)0x0) goto LAB_140068ca2;
        iVar2 = piVar6[1];
        piVar5 = piVar6;
      }
LAB_140068c66:
      *piVar5 = (int)lVar9;
      iVar3 = iVar2 + iVar10;
      iVar8 = (int)local_48;
    }
    lVar7 = (longlong)iVar2;
    piVar5[lVar7] = (int)(short)uVar4;
    piVar5[lVar7 + 1] = iVar10;
    piVar5[1] = iVar3;
    FUN_1400d2d90((undefined8 *)(piVar5 + lVar7 + 2),(undefined8 *)_Str2,(longlong)iVar8);
    *(undefined1 *)((longlong)piVar5 + (longlong)iVar8 + 8U + lVar7 * 4) = 0;
  }
LAB_140068ca2:
  param_1[0x24] = (longlong)piVar5;
LAB_140068ca9:
  *(short *)(local_50 + 0x30) = (short)uVar4;
  if (*(int *)(local_60 + 0xac) < (int)(short)uVar4) {
    FUN_1400117e0(local_58);
  }
  return;
}

