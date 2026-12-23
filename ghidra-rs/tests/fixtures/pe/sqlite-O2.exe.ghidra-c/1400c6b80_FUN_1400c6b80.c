
void FUN_1400c6b80(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  ushort uVar1;
  double *pdVar2;
  double *pdVar3;
  ulonglong *puVar4;
  ushort uVar5;
  uint uVar6;
  int iVar7;
  ulonglong uVar8;
  byte *pbVar9;
  longlong lVar10;
  undefined8 *puVar11;
  ulonglong uVar12;
  int iVar13;
  byte bVar14;
  byte *pbVar15;
  longlong lVar16;
  double dVar17;
  code *pcVar18;
  byte local_88 [56];
  double local_50 [4];
  
  pdVar2 = (double *)*param_3;
  uVar1 = *(ushort *)(pdVar2 + 1);
  switch((&DAT_1400fd450)[uVar1 & 0x3f]) {
  case 1:
    pdVar3 = (double *)*param_1;
    if ((*(byte *)((longlong)pdVar3 + 9) & 0x24) != 0) {
      FUN_140032c20((longlong *)pdVar3);
    }
    dVar17 = pdVar2[1];
    *pdVar3 = *pdVar2;
    pdVar3[1] = dVar17;
    pdVar3[2] = pdVar2[2];
    uVar1 = *(ushort *)(pdVar3 + 1);
    uVar5 = uVar1 & 0xfbff;
    *(ushort *)(pdVar3 + 1) = uVar5;
    if (((uVar1 & 0x12) != 0) && ((*(byte *)((longlong)pdVar2 + 9) & 8) == 0)) {
      *(ushort *)(pdVar3 + 1) = uVar5 | 0x1000;
      FUN_14000d550((longlong *)pdVar3);
      return;
    }
    break;
  case 2:
    if ((uVar1 & 8) == 0) {
      if ((uVar1 & 0x24) == 0) {
        if ((uVar1 & 0x12) == 0) {
          dVar17 = 0.0;
        }
        else {
          dVar17 = FUN_140033c00((longlong)pdVar2);
        }
      }
      else {
        dVar17 = (double)(longlong)*pdVar2;
      }
    }
    else {
      dVar17 = *pdVar2;
    }
    FUN_140005f30(0x32,(longlong)local_88,(undefined1 (*) [16])"%!.15g",dVar17);
    FUN_140033c30(local_88,local_50,0x14,1);
    if ((dVar17 != local_50[0]) || (NAN(dVar17) || NAN(local_50[0]))) {
      FUN_140005f30(0x32,(longlong)local_88,(undefined1 (*) [16])0x140108080,dVar17);
    }
    pcVar18 = (code *)0xffffffffffffffff;
    pbVar15 = local_88;
    iVar7 = -1;
    goto LAB_1400c6e08;
  case 3:
    if (((~(uint)uVar1 & 0x202) == 0) && (*(char *)((longlong)pdVar2 + 10) == '\x01')) {
      pbVar9 = (byte *)pdVar2[2];
    }
    else {
      if ((uVar1 & 1) != 0) {
        return;
      }
      pbVar9 = (byte *)FUN_140033110((ulonglong *)pdVar2,1);
    }
    if (pbVar9 != (byte *)0x0) {
      lVar10 = 3;
      lVar16 = 0;
      do {
        if (pbVar9[lVar10 + -3] == 0x27) {
          lVar16 = lVar16 + 1;
        }
        else if (pbVar9[lVar10 + -3] == 0) goto code_r0x0001400c6d06;
        lVar10 = lVar10 + 1;
      } while( true );
    }
    break;
  case 4:
    uVar8 = FUN_14000d060((ulonglong *)pdVar2);
    puVar4 = (ulonglong *)*param_3;
    uVar12 = puVar4[1];
    if (((uVar12 & 2) == 0) || (*(char *)((longlong)puVar4 + 10) != '\x01')) {
      if ((uVar12 & 0x10) == 0) {
        uVar6 = 0;
        if ((uVar12 & 1) == 0) {
          uVar6 = FUN_1400330e0(puVar4,1);
        }
      }
      else {
        uVar6 = *(uint *)((longlong)puVar4 + 0xc);
        if ((uVar12 & 0x4000) != 0) {
          uVar6 = uVar6 + (int)*puVar4;
        }
      }
    }
    else {
      uVar6 = *(uint *)((longlong)puVar4 + 0xc);
    }
    puVar11 = (undefined8 *)FUN_1400c8710(param_1,(longlong)(int)uVar6 * 2 + 4);
    if (puVar11 != (undefined8 *)0x0) {
      if (0 < (int)uVar6) {
        if (uVar6 == 1) {
          uVar12 = 0;
        }
        else {
          uVar12 = 0;
          do {
            *(char *)((longlong)puVar11 + uVar12 * 2 + 2) =
                 "0123456789ABCDEF%!.20e"[*(byte *)(uVar8 + uVar12) >> 4];
            *(char *)((longlong)puVar11 + uVar12 * 2 + 3) =
                 "0123456789ABCDEF%!.20e"[*(byte *)(uVar8 + uVar12) & 0xf];
            *(char *)((longlong)puVar11 + uVar12 * 2 + 4) =
                 "0123456789ABCDEF%!.20e"[*(byte *)(uVar8 + 1 + uVar12) >> 4];
            *(char *)((longlong)puVar11 + uVar12 * 2 + 5) =
                 "0123456789ABCDEF%!.20e"[*(byte *)(uVar8 + 1 + uVar12) & 0xf];
            uVar12 = uVar12 + 2;
          } while ((uVar6 & 0x7ffffffe) != uVar12);
          if ((uVar6 & 1) == 0) goto LAB_1400c6f01;
        }
        *(char *)((longlong)puVar11 + uVar12 * 2 + 2) =
             "0123456789ABCDEF%!.20e"[*(byte *)(uVar8 + uVar12) >> 4];
        *(char *)((longlong)puVar11 + uVar12 * 2 + 3) =
             "0123456789ABCDEF%!.20e"[*(byte *)(uVar8 + uVar12) & 0xf];
      }
LAB_1400c6f01:
      *(undefined2 *)((longlong)puVar11 + (longlong)(int)uVar6 * 2 + 2) = 0x27;
      *(undefined2 *)puVar11 = 0x2758;
      FUN_14000d700(param_1,puVar11,-1,'\x01',(undefined *)0xffffffffffffffff);
      if (DAT_14011ca28 != 0) {
        iVar7 = (*DAT_14011ca60)(puVar11);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar7;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
                    /* WARNING: Could not recover jumptable at 0x0001400c6f64. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (*DAT_14011ca50)(puVar11);
      return;
    }
    break;
  default:
    pcVar18 = (code *)0x0;
    pbVar15 = &DAT_1400fd295;
    iVar7 = 4;
LAB_1400c6e08:
    FUN_14000d700(param_1,(undefined8 *)pbVar15,iVar7,'\x01',pcVar18);
  }
  return;
code_r0x0001400c6d06:
  pbVar15 = (byte *)FUN_1400c8710(param_1,lVar16 + lVar10);
  if (pbVar15 == (byte *)0x0) {
    return;
  }
  *pbVar15 = 0x27;
  bVar14 = *pbVar9;
  if (bVar14 == 0) {
    iVar13 = 1;
  }
  else {
    uVar12 = 1;
    do {
      iVar7 = (int)uVar12;
      pbVar15[iVar7] = bVar14;
      uVar12 = (longlong)iVar7 + 1;
      if (*pbVar9 == 0x27) {
        pbVar15[uVar12] = 0x27;
        uVar12 = (ulonglong)(iVar7 + 2);
      }
      bVar14 = pbVar9[1];
      iVar13 = (int)uVar12;
      uVar12 = uVar12 & 0xffffffff;
      pbVar9 = pbVar9 + 1;
    } while (bVar14 != 0);
  }
  iVar7 = iVar13 + 1;
  (pbVar15 + iVar13)[0] = 0x27;
  (pbVar15 + iVar13)[1] = 0;
  pcVar18 = FUN_140002d50;
  goto LAB_1400c6e08;
}

