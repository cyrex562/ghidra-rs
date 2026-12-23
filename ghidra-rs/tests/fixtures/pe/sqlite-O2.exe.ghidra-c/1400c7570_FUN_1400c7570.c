
void FUN_1400c7570(longlong *param_1,int param_2,longlong *param_3)

{
  ushort uVar1;
  double *pdVar2;
  longlong *plVar3;
  double dVar4;
  ulonglong *puVar5;
  byte *pbVar6;
  int iVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  int iVar10;
  uint uVar11;
  int iVar12;
  byte *pbVar13;
  ulonglong uVar14;
  char cVar15;
  byte bVar16;
  longlong lVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  bool bVar20;
  
  pdVar2 = (double *)param_3[1];
  uVar1 = *(ushort *)(pdVar2 + 1);
  if ((0xaaaaaaaaaaaaaaaaU >> ((ulonglong)uVar1 & 0x3f) & 1) != 0) {
    return;
  }
  if ((param_2 == 3) &&
     ((0xaaaaaaaaaaaaaaaaU >> ((ulonglong)*(uint *)(param_3[2] + 8) & 0x3f) & 1) != 0)) {
    return;
  }
  uVar11 = *(ushort *)(*param_3 + 8) & 0x3f;
  if ((uVar1 & 0x24) == 0) {
    if ((uVar1 & 8) == 0) {
      if (((uVar1 & 0x12) == 0) || (pdVar2[2] == 0.0)) {
        iVar10 = 0;
      }
      else {
        lVar17 = FUN_140034180((longlong)pdVar2);
        iVar10 = (int)lVar17;
      }
    }
    else {
      lVar17 = FUN_140034140(*pdVar2);
      iVar10 = (int)lVar17;
    }
  }
  else {
    iVar10 = SUB84(*pdVar2,0);
  }
  puVar5 = (ulonglong *)*param_3;
  if ((0x1000000010001U >> uVar11 & 1) == 0) {
    if (puVar5 == (ulonglong *)0x0) {
      return;
    }
    if (((~(uint)puVar5[1] & 0x202) == 0) && (*(char *)((longlong)puVar5 + 10) == '\x01')) {
      pbVar6 = (byte *)puVar5[2];
    }
    else {
      if (((uint)puVar5[1] & 1) != 0) {
        return;
      }
      pbVar6 = (byte *)FUN_140033110(puVar5,1);
    }
    if (pbVar6 == (byte *)0x0) {
      return;
    }
    iVar12 = 0;
    if ((iVar10 < 0) && (bVar16 = *pbVar6, bVar16 != 0)) {
      iVar12 = 0;
      pbVar13 = pbVar6;
      do {
        if (bVar16 < 0xc0) {
          pbVar13 = pbVar13 + 1;
          bVar16 = *pbVar13;
        }
        else {
          do {
            bVar16 = pbVar13[1];
            pbVar13 = pbVar13 + 1;
          } while ((char)bVar16 < -0x40);
        }
        iVar12 = iVar12 + 1;
      } while (bVar16 != 0);
    }
  }
  else {
    uVar14 = puVar5[1];
    if (((uVar14 & 2) == 0) || (*(char *)((longlong)puVar5 + 10) != '\x01')) {
      if ((uVar14 & 0x10) == 0) {
        iVar12 = 0;
        if ((uVar14 & 1) == 0) {
          iVar12 = FUN_1400330e0(puVar5,1);
          puVar5 = (ulonglong *)*param_3;
        }
      }
      else {
        iVar12 = *(int *)((longlong)puVar5 + 0xc);
        if ((uVar14 & 0x4000) != 0) {
          iVar12 = iVar12 + (int)*puVar5;
        }
      }
    }
    else {
      iVar12 = *(int *)((longlong)puVar5 + 0xc);
    }
    pbVar6 = (byte *)FUN_14000d060(puVar5);
    if (pbVar6 == (byte *)0x0) {
      return;
    }
  }
  if (param_2 == 3) {
    pdVar2 = (double *)param_3[2];
    dVar4 = pdVar2[1];
    if (((ulonglong)dVar4 & 0x24) == 0) {
      if (((ulonglong)dVar4 & 8) == 0) {
        if ((((ulonglong)dVar4 & 0x12) == 0) || (pdVar2[2] == 0.0)) {
          iVar7 = 0;
        }
        else {
          lVar17 = FUN_140034180((longlong)pdVar2);
          iVar7 = (int)lVar17;
        }
      }
      else {
        lVar17 = FUN_140034140(*pdVar2);
        iVar7 = (int)lVar17;
      }
    }
    else {
      iVar7 = SUB84(*pdVar2,0);
    }
    bVar20 = -1 < iVar7;
    uVar14 = -(longlong)iVar7;
    if (bVar20) {
      uVar14 = (longlong)iVar7;
    }
  }
  else {
    uVar14 = (ulonglong)*(int *)(*(longlong *)(*param_1 + 0x28) + 0x88);
    bVar20 = true;
  }
  lVar17 = (longlong)iVar12;
  if (iVar10 < 0) {
    uVar19 = iVar10 + lVar17;
    if ((longlong)uVar19 < 0) {
      uVar14 = uVar14 + uVar19;
      uVar19 = 0;
      if ((longlong)uVar14 < 1) {
        uVar14 = 0;
      }
    }
  }
  else if (iVar10 == 0) {
    uVar14 = uVar14 - (0 < (longlong)uVar14);
    uVar19 = 0;
  }
  else {
    uVar19 = (longlong)iVar10 - 1;
  }
  uVar8 = uVar19 - uVar14;
  uVar18 = 0;
  if (0 < (longlong)uVar8) {
    uVar18 = uVar8;
  }
  uVar9 = uVar14;
  if ((longlong)uVar8 < 0) {
    uVar9 = uVar19;
  }
  if (bVar20) {
    uVar9 = uVar14;
    uVar18 = uVar19;
  }
  if ((1L << (sbyte)uVar11 & 0x1000000010001U) == 0) {
    bVar16 = *pbVar6;
    if (bVar16 != 0) {
      for (; uVar18 != 0; uVar18 = uVar18 - 1) {
        if (bVar16 < 0xc0) {
          pbVar6 = pbVar6 + 1;
          bVar16 = *pbVar6;
        }
        else {
          do {
            bVar16 = pbVar6[1];
            pbVar6 = pbVar6 + 1;
          } while ((char)bVar16 < -0x40);
        }
        if (bVar16 == 0) break;
      }
    }
    pbVar13 = pbVar6;
    if ((bVar16 != 0) && (uVar9 != 0)) {
      do {
        if (bVar16 < 0xc0) {
          pbVar13 = pbVar13 + 1;
          bVar16 = *pbVar13;
        }
        else {
          do {
            bVar16 = pbVar13[1];
            pbVar13 = pbVar13 + 1;
          } while ((char)bVar16 < -0x40);
        }
      } while ((bVar16 != 0) && (uVar9 = uVar9 - 1, uVar9 != 0));
    }
    uVar14 = (longlong)pbVar13 - (longlong)pbVar6;
    if ((uVar14 & 0xffffffff80000000) == 0) {
      cVar15 = '\x01';
      goto LAB_1400c7954;
    }
  }
  else {
    uVar14 = 0;
    if (0 < (longlong)(lVar17 - uVar18)) {
      uVar14 = lVar17 - uVar18;
    }
    if ((longlong)(uVar9 + uVar18) <= lVar17) {
      uVar14 = uVar9;
    }
    if ((uVar14 & 0xffffffff80000000) == 0) {
      pbVar6 = pbVar6 + uVar18;
      cVar15 = '\0';
LAB_1400c7954:
      FUN_14000d700(param_1,(undefined8 *)pbVar6,(int)uVar14,cVar15,(undefined *)0xffffffffffffffff)
      ;
      return;
    }
  }
  *(undefined4 *)((longlong)param_1 + 0x24) = 0x12;
  plVar3 = (longlong *)*param_1;
  if (plVar3[5] == 0) {
    bVar20 = false;
    bVar16 = *(byte *)((longlong)plVar3 + 9);
  }
  else {
    bVar20 = *(int *)(plVar3[5] + 0x88) < 0x16;
    bVar16 = *(byte *)((longlong)plVar3 + 9);
  }
  if (((bVar16 & 0x24) != 0) || ((int)plVar3[4] != 0)) {
    FUN_140032b50(plVar3);
  }
  plVar3[2] = (longlong)"string or blob too big";
  plVar3[6] = 0;
  *(undefined4 *)((longlong)plVar3 + 0xc) = 0x16;
  *(undefined2 *)(plVar3 + 1) = 0xa02;
  *(undefined1 *)((longlong)plVar3 + 10) = 1;
  if (!bVar20) {
    return;
  }
  if (plVar3[5] == 0) {
    return;
  }
  lVar17 = *(longlong *)(plVar3[5] + 0x160);
  if (lVar17 == 0) {
    return;
  }
  *(undefined4 *)(lVar17 + 0x18) = 0x12;
  *(int *)(lVar17 + 0x30) = *(int *)(lVar17 + 0x30) + 1;
  return;
}

