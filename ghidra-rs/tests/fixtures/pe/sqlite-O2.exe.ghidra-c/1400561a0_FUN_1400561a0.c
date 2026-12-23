
undefined8 * FUN_1400561a0(ulonglong *param_1,ulonglong param_2,undefined8 *param_3,byte *param_4)

{
  ulonglong uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  uint uVar5;
  int iVar6;
  uint *puVar7;
  longlong lVar8;
  undefined8 *puVar9;
  ulonglong *puVar10;
  ulonglong uVar11;
  undefined8 *puVar12;
  byte *pbVar13;
  byte *pbVar14;
  uint *puVar15;
  byte bVar16;
  longlong lVar17;
  
  uVar1 = *param_1;
  if (param_3 == (undefined8 *)0x0) {
    if (param_4 == (byte *)0x0) {
      param_3 = *(undefined8 **)(uVar1 + 0x10);
joined_r0x0001400562ca:
      if (param_3 != (undefined8 *)0x0) goto LAB_1400562cc;
    }
    else {
      puVar15 = (uint *)(uVar1 + 0x268);
      if (*(longlong *)(uVar1 + 0x278) == 0) {
        puVar7 = (uint *)(uVar1 + 0x26c);
      }
      else {
        bVar16 = *param_4;
        param_2 = param_2 & 0xffffffff;
        if (bVar16 == 0) {
          uVar5 = 0;
        }
        else {
          uVar5 = 0;
          pbVar13 = param_4;
          do {
            pbVar13 = pbVar13 + 1;
            uVar5 = ((byte)(&DAT_1400fd2b0)[bVar16] + uVar5) * -0x61c8864f;
            bVar16 = *pbVar13;
          } while (bVar16 != 0);
        }
        puVar15 = (uint *)(*(longlong *)(uVar1 + 0x278) +
                          ((ulonglong)uVar5 % (ulonglong)*puVar15) * 0x10);
        puVar7 = puVar15;
      }
      uVar5 = *puVar7;
      puVar7 = (uint *)&DAT_14011eb38;
      if (uVar5 != 0) {
        puVar15 = puVar15 + 2;
LAB_14005626a:
        puVar15 = *(uint **)puVar15;
        uVar5 = uVar5 - 1;
        lVar8 = 0;
        do {
          bVar16 = *(byte *)(*(longlong *)(puVar15 + 6) + lVar8);
          if (bVar16 == param_4[lVar8]) {
            if ((ulonglong)bVar16 == 0) {
              puVar7 = puVar15;
              break;
            }
          }
          else if ((&DAT_1400fd2b0)[bVar16] != (&DAT_1400fd2b0)[param_4[lVar8]]) goto LAB_1400562a5;
          lVar8 = lVar8 + 1;
        } while( true );
      }
LAB_1400562af:
      if (*(longlong *)(puVar7 + 4) != 0) {
        param_3 = (undefined8 *)(*(longlong *)(puVar7 + 4) + (param_2 & 0xff) * 0x28 + -0x28);
        goto joined_r0x0001400562ca;
      }
    }
  }
  else {
LAB_1400562cc:
    if (param_3[3] != 0) {
      return param_3;
    }
  }
  if (*(longlong *)(uVar1 + 0x178) == 0) goto LAB_1400563c0;
  if (param_4 == (byte *)0x0) {
LAB_1400564d2:
    puVar9 = *(undefined8 **)(uVar1 + 0x10);
  }
  else {
    lVar8 = FUN_1400d1d60((longlong)param_4);
    puVar9 = FUN_14001cfd0(uVar1,lVar8 + 1U);
    if (puVar9 != (undefined8 *)0x0) {
      FUN_1400d2d90(puVar9,(undefined8 *)param_4,lVar8 + 1U);
      (**(code **)(uVar1 + 0x178))(*(undefined8 *)(uVar1 + 0x188),uVar1,param_2 & 0xff,puVar9);
      if (*(longlong *)(uVar1 + 0x300) == 0) {
        if (puVar9 < *(undefined8 **)(uVar1 + 0x1f0)) {
          if (puVar9 < *(undefined8 **)(uVar1 + 0x1e0)) {
            if (puVar9 < *(undefined8 **)(uVar1 + 0x1e8)) goto LAB_14005636e;
            *puVar9 = *(undefined8 *)(uVar1 + 0x1c8);
            *(undefined8 **)(uVar1 + 0x1c8) = puVar9;
          }
          else {
            *puVar9 = *(undefined8 *)(uVar1 + 0x1d8);
            *(undefined8 **)(uVar1 + 0x1d8) = puVar9;
          }
        }
        else {
LAB_14005636e:
          if (DAT_14011ca28 != 0) {
            iVar6 = (*DAT_14011ca60)(puVar9);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(puVar9);
        }
      }
      else {
        FUN_14001cf80(uVar1,(ulonglong)puVar9);
      }
LAB_1400563c0:
      if (*(longlong *)(uVar1 + 0x180) != 0) {
        puVar10 = FUN_14001cfd0(uVar1,0x38);
        if (puVar10 != (ulonglong *)0x0) {
          *puVar10 = 0;
          puVar10[1] = 0;
          puVar10[4] = 0;
          puVar10[5] = 0;
          puVar10[2] = 0;
          puVar10[3] = 0;
          puVar10[6] = 0;
          *(undefined2 *)(puVar10 + 1) = 1;
          puVar10[5] = uVar1;
          FUN_14000d980((longlong *)puVar10,(undefined8 *)param_4,-1,'\x01',(undefined *)0x0);
          if (((~(uint)puVar10[1] & 0x202) == 0) && (*(char *)((longlong)puVar10 + 10) == '\x02')) {
            uVar11 = puVar10[2];
          }
          else {
            if (((uint)puVar10[1] & 1) != 0) goto LAB_140056471;
            uVar11 = FUN_140033110(puVar10,2);
          }
          if (uVar11 != 0) {
            (**(code **)(uVar1 + 0x180))
                      (*(undefined8 *)(uVar1 + 0x188),uVar1,*(undefined1 *)(uVar1 + 0x60));
          }
        }
LAB_140056471:
        FUN_14000d600((longlong *)puVar10);
      }
      if (param_4 == (byte *)0x0) goto LAB_1400564d2;
    }
    puVar15 = (uint *)(uVar1 + 0x268);
    if (*(longlong *)(uVar1 + 0x278) == 0) {
      puVar7 = (uint *)(uVar1 + 0x26c);
    }
    else {
      bVar16 = *param_4;
      if (bVar16 == 0) {
        uVar5 = 0;
      }
      else {
        uVar5 = 0;
        pbVar13 = param_4;
        do {
          pbVar13 = pbVar13 + 1;
          uVar5 = ((byte)(&DAT_1400fd2b0)[bVar16] + uVar5) * -0x61c8864f;
          bVar16 = *pbVar13;
        } while (bVar16 != 0);
      }
      puVar15 = (uint *)(*(longlong *)(uVar1 + 0x278) +
                        ((ulonglong)uVar5 % (ulonglong)*puVar15) * 0x10);
      puVar7 = puVar15;
    }
    uVar5 = *puVar7;
    puVar7 = (uint *)&DAT_14011eb38;
    if (uVar5 != 0) {
      puVar15 = puVar15 + 2;
LAB_140056516:
      puVar15 = *(uint **)puVar15;
      uVar5 = uVar5 - 1;
      lVar8 = 0;
      do {
        bVar16 = *(byte *)(*(longlong *)(puVar15 + 6) + lVar8);
        if (bVar16 == param_4[lVar8]) {
          if ((ulonglong)bVar16 == 0) {
            puVar7 = puVar15;
            break;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar16] != (&DAT_1400fd2b0)[param_4[lVar8]]) goto LAB_140056555;
        lVar8 = lVar8 + 1;
      } while( true );
    }
LAB_14005655e:
    if (*(longlong *)(puVar7 + 4) == 0) goto LAB_1400566b9;
    puVar9 = (undefined8 *)(*(longlong *)(puVar7 + 4) + (param_2 & 0xff) * 0x28 + -0x28);
  }
  if (puVar9 != (undefined8 *)0x0) {
    if (puVar9[3] != 0) {
      return puVar9;
    }
    pbVar13 = (byte *)*puVar9;
    lVar8 = 0;
LAB_1400565a0:
    if (pbVar13 != (byte *)0x0) {
      puVar15 = (uint *)(uVar1 + 0x26c);
      puVar7 = (uint *)(uVar1 + 0x268);
      if (*(longlong *)(uVar1 + 0x278) != 0) {
        bVar16 = *pbVar13;
        uVar5 = 0;
        if (bVar16 != 0) {
          pbVar14 = pbVar13;
          do {
            pbVar14 = pbVar14 + 1;
            uVar5 = ((byte)(&DAT_1400fd2b0)[bVar16] + uVar5) * -0x61c8864f;
            bVar16 = *pbVar14;
          } while (bVar16 != 0);
        }
        puVar15 = (uint *)(*(longlong *)(uVar1 + 0x278) +
                          ((ulonglong)uVar5 % (ulonglong)*(uint *)(uVar1 + 0x268)) * 0x10);
        puVar7 = puVar15;
      }
      uVar5 = *puVar15;
      puVar15 = (uint *)&DAT_14011eb38;
      if (uVar5 != 0) {
        puVar15 = puVar7 + 2;
LAB_140056616:
        puVar15 = *(uint **)puVar15;
        uVar5 = uVar5 - 1;
        lVar17 = 0;
        do {
          bVar16 = *(byte *)(*(longlong *)(puVar15 + 6) + lVar17);
          if (bVar16 == pbVar13[lVar17]) {
            if ((ulonglong)bVar16 == 0) break;
          }
          else if ((&DAT_1400fd2b0)[bVar16] != (&DAT_1400fd2b0)[pbVar13[lVar17]])
          goto LAB_140056660;
          lVar17 = lVar17 + 1;
        } while( true );
      }
      goto LAB_140056670;
    }
    puVar12 = *(undefined8 **)(uVar1 + 0x10);
    lVar17 = puVar12[3];
    goto joined_r0x000140056691;
  }
LAB_1400566b9:
  FUN_1400117e0((longlong *)param_1);
  *(undefined4 *)(param_1 + 3) = 0x101;
  return (undefined8 *)0x0;
LAB_1400562a5:
  if (uVar5 == 0) goto LAB_1400562af;
  goto LAB_14005626a;
LAB_140056555:
  if (uVar5 == 0) goto LAB_14005655e;
  goto LAB_140056516;
LAB_140056660:
  if (uVar5 == 0) goto code_r0x000140056664;
  goto LAB_140056616;
code_r0x000140056664:
  puVar15 = (uint *)&DAT_14011eb38;
LAB_140056670:
  lVar17 = *(longlong *)(puVar15 + 4) + (ulonglong)(byte)(&DAT_14010129c)[lVar8] * 0x28;
  puVar12 = (undefined8 *)(lVar17 + -0x28);
  lVar17 = *(longlong *)(lVar17 + -0x10);
joined_r0x000140056691:
  if (lVar17 != 0) {
    uVar2 = *puVar12;
    uVar3 = puVar12[1];
    uVar4 = puVar12[3];
    puVar9[2] = puVar12[2];
    puVar9[3] = uVar4;
    *puVar9 = uVar2;
    puVar9[1] = uVar3;
    puVar9[4] = 0;
    return puVar9;
  }
  lVar8 = lVar8 + 1;
  if (lVar8 == 3) goto LAB_1400566b9;
  goto LAB_1400565a0;
}

