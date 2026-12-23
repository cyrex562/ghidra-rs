
uint FUN_140008ab0(double *param_1,double *param_2,double param_3,longlong *param_4)

{
  char cVar1;
  ushort uVar2;
  double dVar3;
  int *piVar4;
  longlong lVar5;
  longlong lVar6;
  ulonglong *puVar7;
  double dVar8;
  undefined8 uVar9;
  longlong lVar10;
  longlong lVar11;
  longlong lVar12;
  longlong lVar13;
  uint uVar14;
  int iVar15;
  uint uVar16;
  undefined4 uVar17;
  int iVar18;
  longlong *plVar19;
  undefined8 uVar20;
  byte *pbVar21;
  undefined8 *puVar22;
  undefined8 *puVar23;
  int iVar24;
  longlong *plVar25;
  ulonglong uVar26;
  double *pdVar27;
  undefined2 uVar28;
  longlong lVar29;
  longlong *plVar30;
  char *pcVar31;
  longlong lVar32;
  int iVar33;
  ulonglong uVar34;
  int iVar35;
  byte bVar36;
  byte *pbVar37;
  double dVar38;
  int iVar39;
  bool bVar40;
  double local_208;
  undefined8 *puStack_200;
  undefined8 local_1f8;
  uint local_1f0;
  ushort local_1ec;
  longlong *local_d8;
  longlong local_d0;
  longlong *local_c8;
  longlong *local_c0;
  undefined8 *local_b8;
  int local_b0;
  int local_ac;
  longlong local_a8;
  double local_a0;
  int local_94;
  longlong *local_90;
  ulonglong local_88;
  double local_80;
  byte *local_78;
  byte local_69;
  
  if (param_1 == (double *)0x0) {
    pcVar31 = "API called with NULL prepared statement";
LAB_140009ae0:
    FUN_140005f90(0x15,(undefined1 (*) [16])pcVar31,param_3,param_4);
    FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,0x14ccd
                 );
    return 0x15;
  }
  local_90 = (longlong *)*param_1;
  if (local_90 == (longlong *)0x0) {
    pcVar31 = "API called with finalized prepared statement";
    goto LAB_140009ae0;
  }
  *(undefined1 *)((longlong)param_1 + 0xcd) = 0;
  local_94 = 0;
LAB_140008b20:
  if (*(int *)((longlong)param_1 + 0x24) != 0x2df20da3) {
    plVar30 = (longlong *)*param_1;
    if (0 < (longlong)param_1[0x18]) {
      param_2 = param_1;
      FUN_14000cd20(plVar30,(longlong)param_1);
    }
    uVar14 = FUN_14000ce70((longlong *)param_1,param_2,(longlong)param_3,param_4);
    *(undefined4 *)((longlong)param_1 + 0x24) = 0x2df20da3;
    *(undefined4 *)(param_1 + 7) = 0;
    *(undefined2 *)((longlong)param_1 + 0xca) = 0xff02;
    param_1[8] = 0.0;
    param_1[6] = -NAN;
    *(undefined4 *)(param_1 + 9) = 0;
    param_1[0xb] = 0.0;
    if ((uVar14 != 0) || (*(char *)((longlong)plVar30 + 99) != '\0')) {
      FUN_1400303b0(plVar30,uVar14);
    }
  }
  puVar22 = (undefined8 *)*param_1;
  if (*(char *)((longlong)puVar22 + 99) != '\0') goto LAB_140009c52;
  uVar14 = *(uint *)(param_1 + 0x1a);
  if (*(int *)((longlong)param_1 + 0x34) < 0) {
    if ((uVar14 & 3) == 0) {
      if (*(int *)(puVar22 + 0x1b) == 0) {
        *(undefined4 *)(puVar22 + 0x33) = 0;
      }
      if ((((*(byte *)((longlong)puVar22 + 0x6a) & 0x82) != 0) &&
          (*(char *)((longlong)puVar22 + 0xc5) == '\0')) && (param_1[0x1f] != 0.0)) {
        piVar4 = (int *)*puVar22;
        if ((*piVar4 < 2) || (*(code **)(piVar4 + 0x22) == (code *)0x0)) {
          (**(code **)(piVar4 + 0x1e))(piVar4,&local_208);
          param_1[0x18] = (double)(longlong)(local_208 * 86400000.0);
        }
        else {
          (**(code **)(piVar4 + 0x22))(piVar4,param_1 + 0x18);
        }
      }
      *(int *)(puVar22 + 0x1b) = *(int *)(puVar22 + 0x1b) + 1;
      uVar14 = *(uint *)(param_1 + 0x1a);
      if (-1 < (char)uVar14) {
        *(int *)(puVar22 + 0x1c) = *(int *)(puVar22 + 0x1c) + 1;
        uVar14 = *(uint *)(param_1 + 0x1a);
      }
      if ((uVar14 & 0x100) != 0) {
        *(int *)((longlong)puVar22 + 0xdc) = *(int *)((longlong)puVar22 + 0xdc) + 1;
        uVar14 = *(uint *)(param_1 + 0x1a);
      }
      *(undefined4 *)((longlong)param_1 + 0x34) = 0;
      goto joined_r0x000140009139;
    }
    *(undefined4 *)(param_1 + 7) = 0x11;
    uVar14 = 1;
    if (*(char *)((longlong)param_1 + 0xcc) < '\0') {
      uVar14 = FUN_140030b60((longlong *)param_1);
    }
  }
  else {
joined_r0x000140009139:
    if ((uVar14 & 0xc) == 0) {
      *(int *)((longlong)puVar22 + 0xe4) = *(int *)((longlong)puVar22 + 0xe4) + 1;
      uVar16 = FUN_140034470(param_1);
      *(int *)((longlong)puVar22 + 0xe4) = *(int *)((longlong)puVar22 + 0xe4) + -1;
      uVar14 = 100;
      if (uVar16 != 100) goto LAB_14000916a;
    }
    else {
      dVar38 = *param_1;
      local_69 = 1;
      if ((uVar14 & 0xc) != 4) {
        local_69 = *(byte *)((longlong)dVar38 + 0x33) & 1;
      }
      local_80 = param_1[0xe];
      plVar30 = (longlong *)((longlong)local_80 + 0x38);
      FUN_14002f960(plVar30,8);
      param_1[0x15] = 0.0;
      if (*(int *)(param_1 + 7) == 7) {
        uVar16 = 1;
        if ((*(char *)((longlong)dVar38 + 99) == '\0') &&
           (*(char *)((longlong)dVar38 + 100) == '\0')) {
          *(undefined1 *)((longlong)dVar38 + 99) = 1;
          if (0 < *(int *)((longlong)dVar38 + 0xe4)) {
            *(undefined4 *)((longlong)dVar38 + 0x198) = 1;
          }
          *(int *)((longlong)dVar38 + 0x1a0) = *(int *)((longlong)dVar38 + 0x1a0) + 1;
          *(undefined2 *)((longlong)dVar38 + 0x1a4) = 0;
          if (*(longlong *)((longlong)dVar38 + 0x160) != 0) {
            *(undefined4 *)(*(longlong *)((longlong)dVar38 + 0x160) + 0x18) = 7;
          }
        }
      }
      else {
        if (local_69 == 0) {
          iVar18 = *(int *)(param_1 + 0x13);
          local_78 = (byte *)CONCAT44(local_78._4_4_,*(undefined4 *)(param_1 + 0x1a));
          plVar25 = (longlong *)0x0;
LAB_140008d99:
          local_88 = 0;
          plVar19 = (longlong *)0x0;
        }
        else {
          dVar3 = param_1[0xe];
          plVar25 = (longlong *)((longlong)dVar3 + 0x1f8);
          local_78 = (byte *)CONCAT44(local_78._4_4_,*(undefined4 *)(param_1 + 0x1a));
          iVar18 = *(int *)(param_1 + 0x13);
          if ((*(byte *)((longlong)dVar3 + 0x200) & 0x10) == 0) goto LAB_140008d99;
          uVar14 = *(int *)((longlong)dVar3 + 0x204) >> 3;
          local_88 = (ulonglong)uVar14;
          plVar19 = *(longlong **)((longlong)dVar3 + 0x208);
          if (0 < (int)uVar14) {
            if (uVar14 < 4) {
              uVar26 = 0;
            }
            else {
              uVar26 = 0;
              do {
                iVar18 = iVar18 + *(int *)(plVar19[uVar26] + 8) + *(int *)(plVar19[uVar26 + 1] + 8)
                         + *(int *)(plVar19[uVar26 + 2] + 8) + *(int *)(plVar19[uVar26 + 3] + 8);
                uVar26 = uVar26 + 4;
              } while ((uVar14 & 0x7ffffffc) != uVar26);
              if ((ulonglong)(uVar14 & 3) == 0) goto LAB_140008da6;
            }
            uVar34 = 0;
            do {
              iVar18 = iVar18 + *(int *)(plVar19[uVar26 + uVar34] + 8);
              uVar34 = uVar34 + 1;
            } while ((uVar14 & 3) != uVar34);
          }
        }
LAB_140008da6:
        iVar39 = *(int *)((longlong)param_1 + 0x34);
        iVar15 = iVar39 + 1;
        if (iVar39 < iVar18) {
          local_78 = (byte *)((ulonglong)local_78 & 0xffffffff0000000c);
          bVar36 = local_69;
          local_c8 = plVar25;
          local_c0 = plVar30;
          local_b8 = puVar22;
          local_ac = iVar15;
          local_a0 = dVar38;
          do {
            plVar30 = local_c8;
            pdVar27 = param_1 + 0x12;
            iVar35 = iVar39 - *(int *)(param_1 + 0x13);
            iVar24 = iVar39;
            if (*(int *)(param_1 + 0x13) <= iVar39) {
              pdVar27 = (double *)*plVar19;
              iVar33 = *(int *)(pdVar27 + 1);
              iVar24 = iVar35;
              if (iVar33 <= iVar35) {
                plVar25 = plVar19;
                do {
                  plVar25 = plVar25 + 1;
                  iVar24 = iVar24 - iVar33;
                  pdVar27 = (double *)*plVar25;
                  iVar33 = *(int *)(pdVar27 + 1);
                } while (iVar33 <= iVar24);
              }
            }
            dVar3 = *pdVar27;
            lVar29 = (longlong)iVar24;
            if (bVar36 != 0) {
              if (*(char *)((longlong)dVar3 + 1 + lVar29 * 0x18) == -4) {
                lVar32 = lVar29 * 0x18 + (longlong)dVar3;
                iVar24 = (int)local_88;
                if (iVar24 < 1) {
                  uVar26 = 0;
LAB_140008eb3:
                  if ((int)uVar26 != iVar24) goto LAB_140008f70;
                }
                else {
                  uVar26 = 0;
                  do {
                    if (plVar19[uVar26] == *(longlong *)(lVar32 + 0x10)) goto LAB_140008eb3;
                    uVar26 = uVar26 + 1;
                  } while (local_88 != uVar26);
                }
                local_b0 = iVar24 * 8 + 8;
                local_d0 = lVar32;
                local_a8 = lVar29;
                uVar20 = FUN_140032d90(local_c8,local_b0,(uint)(iVar24 != 0));
                *(int *)(param_1 + 7) = (int)uVar20;
                puVar22 = local_b8;
                if ((int)uVar20 != 0) {
                  uVar16 = 1;
                  goto LAB_140008fb6;
                }
                plVar19 = (longlong *)plVar30[2];
                local_88 = (ulonglong)(iVar24 + 1);
                plVar19[iVar24] = *(longlong *)(local_d0 + 0x10);
                *(ushort *)(plVar30 + 1) = *(ushort *)(plVar30 + 1) & 0x3e40 | 0x10;
                *(int *)((longlong)plVar30 + 0xc) = local_b0;
                iVar18 = iVar18 + *(int *)(*(longlong *)(local_d0 + 0x10) + 8);
                lVar29 = local_a8;
                dVar38 = local_a0;
                bVar36 = local_69;
              }
            }
LAB_140008f70:
            if ((int)local_78 != 8) {
              iVar15 = local_ac;
LAB_140008fd0:
              *(int *)((longlong)param_1 + 0x34) = iVar15;
              plVar30 = (longlong *)((longlong)local_80 + 0x38);
              if (*(int *)((longlong)dVar38 + 0x198) != 0) {
                *(undefined4 *)(param_1 + 7) = 9;
                FUN_140032430((longlong *)param_1,"interrupted");
                uVar16 = 1;
                goto LAB_14000916a;
              }
              pbVar37 = (byte *)((longlong)dVar3 + lVar29 * 0x18);
              local_208 = 0.0;
              puStack_200 = (undefined8 *)0x0;
              local_1f8 = 0x3b9aca0000000000;
              local_1f0 = 0;
              local_1ec = 0;
              pcVar31 = "program";
              local_78 = pbVar37;
              switch(pbVar37[1]) {
              case 0xef:
              case 0xfb:
                goto switchD_140009059_caseD_ef;
              case 0xf0:
                goto LAB_140009642;
              case 0xf1:
                uVar14 = **(uint **)(pbVar37 + 0x10);
                local_a8 = lVar29;
                if (uVar14 == 0) goto LAB_140009787;
                uVar16 = 1;
                do {
                  FUN_1400058e0();
                  uVar16 = uVar16 + 1;
                } while (uVar16 <= uVar14);
                dVar38 = local_a0;
                if (local_1f0 + 1 < (uint)local_1f8) {
                  *(undefined1 *)((longlong)puStack_200 + (ulonglong)local_1f0) = 0x5d;
                  pbVar37 = local_78;
                  local_1f0 = local_1f0 + 1;
                }
                else {
LAB_140009787:
                  pbVar37 = local_78;
                  FUN_140005af0((longlong *)&local_208,(undefined8 *)&DAT_1400fe9b0,1);
                }
                plVar30 = (longlong *)((longlong)local_80 + 0x38);
                lVar29 = local_a8;
                goto switchD_140009059_caseD_ef;
              case 0xf2:
                break;
              case 0xf3:
LAB_1400096be:
                FUN_1400058e0();
                goto switchD_140009059_caseD_ef;
              case 0xf4:
                break;
              case 0xf5:
                uVar2 = *(ushort *)(*(longlong *)(pbVar37 + 0x10) + 8);
                if ((uVar2 & 2) != 0) {
                  pbVar21 = (byte *)(*(longlong *)(pbVar37 + 0x10) + 0x10);
                  goto LAB_1400097e1;
                }
                if ((uVar2 & 0x24) == 0) {
                  if ((uVar2 & 8) == 0) {
                    pcVar31 = "NULL";
                    if ((uVar2 & 1) == 0) {
                      pcVar31 = "(blob)";
                    }
                    goto switchD_140009059_caseD_fc;
                  }
                  goto LAB_1400096be;
                }
                break;
              default:
                pbVar21 = pbVar37 + 0x10;
                goto LAB_1400097e1;
              case 0xf7:
                lVar32 = *(longlong *)(pbVar37 + 0x10);
                FUN_1400058e0();
                if (*(short *)(lVar32 + 6) != 0) {
                  uVar26 = 0;
                  do {
                    puVar23 = *(undefined8 **)(lVar32 + 0x20 + uVar26 * 8);
                    pcVar31 = "";
                    if (puVar23 != (undefined8 *)0x0) {
                      pcVar31 = (char *)*puVar23;
                    }
                    strcmp(pcVar31,"BINARY");
                    FUN_1400058e0();
                    uVar26 = uVar26 + 1;
                  } while (uVar26 < *(ushort *)(lVar32 + 6));
                }
                if (local_1f0 + 1 < (uint)local_1f8) {
                  *(undefined1 *)((longlong)puStack_200 + (ulonglong)local_1f0) = 0x29;
                  local_1f0 = local_1f0 + 1;
                }
                else {
                  FUN_140005af0((longlong *)&local_208,(undefined8 *)&DAT_1400fe95d,1);
                }
                plVar30 = (longlong *)((longlong)local_80 + 0x38);
                dVar38 = local_a0;
LAB_140009807:
                pbVar37 = local_78;
switchD_140009059_caseD_ef:
                if ((((local_1ec & 7) != 0) && (*(char *)((longlong)dVar38 + 99) == '\0')) &&
                   (*(char *)((longlong)dVar38 + 100) == '\0')) {
                  *(undefined1 *)((longlong)dVar38 + 99) = 1;
                  if (0 < *(int *)((longlong)dVar38 + 0xe4)) {
                    *(undefined4 *)((longlong)dVar38 + 0x198) = 1;
                  }
                  *(int *)((longlong)dVar38 + 0x1a0) = *(int *)((longlong)dVar38 + 0x1a0) + 1;
                  *(undefined2 *)((longlong)dVar38 + 0x1a4) = 0;
                  if (*(longlong *)((longlong)dVar38 + 0x160) != 0) {
                    *(undefined4 *)(*(longlong *)((longlong)dVar38 + 0x160) + 0x18) = 7;
                  }
                }
                if (puStack_200 == (undefined8 *)0x0) {
LAB_140009893:
                  puVar23 = puStack_200;
                }
                else {
                  *(undefined1 *)((longlong)puStack_200 + (ulonglong)local_1f0) = 0;
                  if ((local_1f8._4_4_ == 0) || ((local_1ec & 0x400) != 0)) goto LAB_140009893;
                  puVar23 = FUN_14001d270((longlong *)&local_208);
                }
                dVar3 = local_80;
                if (((ulonglong)param_1[0x1a] & 0xc) == 8) {
                  if ((*(byte *)((longlong)local_80 + 0x41) & 0x24) == 0) {
                    *(longlong *)((longlong)local_80 + 0x38) = (longlong)*(int *)(pbVar37 + 4);
                    *(undefined2 *)((longlong)local_80 + 0x40) = 4;
                  }
                  else {
                    FUN_140034420(plVar30,(longlong)*(int *)(pbVar37 + 4));
                  }
                  pbVar37 = local_78;
                  if ((*(byte *)((longlong)dVar3 + 0x79) & 0x24) == 0) {
                    *(longlong *)((longlong)dVar3 + 0x70) = (longlong)*(int *)(local_78 + 8);
                    *(undefined2 *)((longlong)dVar3 + 0x78) = 4;
                  }
                  else {
                    FUN_140034420((longlong *)((longlong)dVar3 + 0x70),
                                  (longlong)*(int *)(local_78 + 8));
                  }
                  if ((*(byte *)((longlong)dVar3 + 0xb1) & 0x24) == 0) {
                    *(longlong *)((longlong)dVar3 + 0xa8) = (longlong)*(int *)(pbVar37 + 0xc);
                    *(undefined2 *)((longlong)dVar3 + 0xb0) = 4;
                  }
                  else {
                    FUN_140034420((longlong *)((longlong)dVar3 + 0xa8),
                                  (longlong)*(int *)(pbVar37 + 0xc));
                  }
                  uVar28 = 4;
                  lVar29 = 0xe0;
                }
                else {
                  if ((*(byte *)((longlong)local_80 + 0x41) & 0x24) == 0) {
                    *(longlong *)((longlong)local_80 + 0x38) = lVar29;
                    *(undefined2 *)((longlong)local_80 + 0x40) = 4;
                  }
                  else {
                    FUN_140034420(plVar30,lVar29);
                  }
                  pbVar37 = local_78;
                  FUN_14000d980((longlong *)((longlong)dVar3 + 0x70),
                                (undefined8 *)
                                (&DAT_1400fe9bc +
                                *(int *)(&DAT_1400fe9bc + (ulonglong)*local_78 * 4)),-1,'\x01',
                                (undefined *)0x0);
                  if ((*(byte *)((longlong)dVar3 + 0xb1) & 0x24) == 0) {
                    *(longlong *)((longlong)dVar3 + 0xa8) = (longlong)*(int *)(pbVar37 + 4);
                    *(undefined2 *)((longlong)dVar3 + 0xb0) = 4;
                  }
                  else {
                    FUN_140034420((longlong *)((longlong)dVar3 + 0xa8),
                                  (longlong)*(int *)(pbVar37 + 4));
                  }
                  if ((*(byte *)((longlong)dVar3 + 0xe9) & 0x24) == 0) {
                    *(longlong *)((longlong)dVar3 + 0xe0) = (longlong)*(int *)(pbVar37 + 8);
                    *(undefined2 *)((longlong)dVar3 + 0xe8) = 4;
                  }
                  else {
                    FUN_140034420((longlong *)((longlong)dVar3 + 0xe0),
                                  (longlong)*(int *)(pbVar37 + 8));
                  }
                  if ((*(byte *)((longlong)dVar3 + 0x121) & 0x24) == 0) {
                    *(longlong *)((longlong)dVar3 + 0x118) = (longlong)*(int *)(pbVar37 + 0xc);
                    *(undefined2 *)((longlong)dVar3 + 0x120) = 4;
                  }
                  else {
                    FUN_140034420((longlong *)((longlong)dVar3 + 0x118),
                                  (longlong)*(int *)(pbVar37 + 0xc));
                  }
                  if ((*(byte *)((longlong)dVar3 + 0x191) & 0x24) == 0) {
                    *(ulonglong *)((longlong)dVar3 + 0x188) = (ulonglong)*(ushort *)(pbVar37 + 2);
                    *(undefined2 *)((longlong)dVar3 + 400) = 4;
                    if ((*(byte *)((longlong)dVar3 + 0x1c9) & 0x24) != 0) goto LAB_140009a34;
LAB_140009a5b:
                    *(undefined2 *)((longlong)dVar3 + 0x1c8) = 1;
                  }
                  else {
                    FUN_140034420((longlong *)((longlong)dVar3 + 0x188),
                                  (ulonglong)*(ushort *)(pbVar37 + 2));
                    if ((*(byte *)((longlong)dVar3 + 0x1c9) & 0x24) == 0) goto LAB_140009a5b;
LAB_140009a34:
                    FUN_140032c20((longlong *)((longlong)dVar3 + 0x1c0));
                  }
                  uVar28 = 8;
                  lVar29 = 0x150;
                }
                FUN_14000d980((longlong *)((longlong)dVar3 + lVar29),puVar23,-1,'\x01',FUN_140002d50
                             );
                *(undefined2 *)(param_1 + 0x19) = uVar28;
                param_1[0x15] = (double)local_c0;
                bVar40 = *(char *)((longlong)dVar38 + 99) != '\0';
                uVar17 = 7;
                if (!bVar40) {
                  uVar17 = 0;
                }
                *(undefined4 *)(param_1 + 7) = uVar17;
                uVar16 = 1;
                if (bVar40) goto LAB_14000916a;
                uVar14 = 100;
                goto LAB_140009280;
              case 0xf8:
LAB_140009642:
                FUN_1400058e0();
                goto switchD_140009059_caseD_ef;
              case 0xfa:
                pbVar21 = *(byte **)(pbVar37 + 0x10);
LAB_1400097e1:
                pcVar31 = *(char **)pbVar21;
                if (pcVar31 == (char *)0x0) goto switchD_140009059_caseD_ef;
switchD_140009059_caseD_fc:
                uVar14 = FUN_1400d1d60((longlong)pcVar31);
                FUN_140005af0((longlong *)&local_208,(undefined8 *)pcVar31,uVar14 & 0x3fffffff);
                goto LAB_140009807;
              case 0xfc:
                goto switchD_140009059_caseD_fc;
              case 0xfd:
                FUN_1400058e0();
                goto switchD_140009059_caseD_ef;
              case 0xfe:
                FUN_1400058e0();
                goto switchD_140009059_caseD_ef;
              }
              FUN_1400058e0();
              goto switchD_140009059_caseD_ef;
            }
            cVar1 = *(char *)((longlong)dVar3 + lVar29 * 0x18);
            if ((cVar1 == -0x4c) || ((0 < iVar39 && (cVar1 == '?')))) {
              goto LAB_140008fd0;
            }
            iVar24 = iVar15 + 1;
            bVar40 = iVar15 < iVar18;
            iVar39 = iVar15;
            iVar15 = iVar24;
          } while (bVar40);
        }
        *(undefined4 *)(param_1 + 7) = 0;
        uVar16 = 0x65;
LAB_140008fb6:
        *(int *)((longlong)param_1 + 0x34) = iVar15;
      }
LAB_14000916a:
      uVar14 = uVar16;
      if (0 < (longlong)param_1[0x18]) {
        FUN_14000cd20(puVar22,(longlong)param_1);
      }
      if (uVar14 == 0x65) {
        uVar14 = 0x65;
        if (*(char *)((longlong)puVar22 + 0x61) != '\0') {
          iVar18 = *(int *)(puVar22 + 5);
          if (iVar18 < 1) {
            *(undefined4 *)(param_1 + 7) = 0;
          }
          else {
            iVar15 = 0;
            lVar32 = 8;
            lVar29 = 0;
            do {
              lVar5 = puVar22[4];
              plVar30 = *(longlong **)(lVar5 + lVar32);
              if (plVar30 != (longlong *)0x0) {
                plVar25 = (longlong *)plVar30[1];
                plVar25[1] = *plVar30;
                lVar6 = *(longlong *)(*plVar25 + 0x120);
                if (((lVar6 != 0) &&
                    (iVar39 = *(int *)(lVar6 + 0x18), *(undefined4 *)(lVar6 + 0x18) = 0, 0 < iVar39)
                    ) && (((code *)puVar22[0x2d] != (code *)0x0 && (iVar15 == 0)))) {
                  iVar15 = (*(code *)puVar22[0x2d])
                                     (puVar22[0x2e],puVar22,*(undefined8 *)(lVar5 + -8 + lVar32));
                  iVar18 = *(int *)(puVar22 + 5);
                }
              }
              lVar29 = lVar29 + 1;
              lVar32 = lVar32 + 0x20;
            } while (lVar29 < iVar18);
            *(int *)(param_1 + 7) = iVar15;
            uVar14 = 1;
            if (iVar15 != 0) goto LAB_140009280;
          }
          uVar14 = 0x65;
        }
      }
      else if (*(char *)((longlong)param_1 + 0xcc) < '\0') {
        uVar14 = FUN_140030b60((longlong *)param_1);
      }
    }
LAB_140009280:
    *(uint *)(puVar22 + 10) = uVar14;
    if ((((*(uint *)(param_1 + 7) != 0) || (*(char *)((longlong)*param_1 + 99) != '\0')) &&
        (uVar16 = FUN_1400303b0((longlong *)*param_1,*(uint *)(param_1 + 7)), uVar16 == 7)) &&
       (*(undefined4 *)(param_1 + 7) = 7, *(char *)((longlong)param_1 + 0xcc) < '\0')) {
      uVar14 = 7;
    }
  }
  param_2 = &local_208;
  uVar14 = uVar14 & *(uint *)((longlong)puVar22 + 0x54);
  if (uVar14 != 0x11) {
    return uVar14;
  }
  if (local_94 == 0x32) {
    return 0x11;
  }
  iVar18 = *(int *)((longlong)param_1 + 0x34);
  plVar30 = (longlong *)*param_1;
  param_4 = (longlong *)(ulonglong)*(byte *)((longlong)param_1 + 0xcc);
  uVar14 = FUN_140013f30(plVar30,(longlong *)param_1[0x1f],0xffffffff,(ulonglong)param_4,param_1,
                         &local_d8,(longlong *)0x0);
  plVar25 = local_d8;
  if (uVar14 == 0) {
    FUN_1400d2d90(param_2,local_d8,0x130);
    FUN_1400d2d90(plVar25,param_1,0x130);
    param_3 = 1.50195956335739e-321;
    FUN_1400d2d90(param_1,param_2,0x130);
    dVar38 = param_1[2];
    dVar3 = (double)plVar25[1];
    dVar8 = (double)plVar25[2];
    plVar25[1] = (longlong)param_1[1];
    plVar25[2] = (longlong)dVar38;
    param_1[1] = dVar3;
    param_1[2] = dVar8;
    dVar38 = (double)plVar25[0x1f];
    plVar25[0x1f] = (longlong)param_1[0x1f];
    param_1[0x1f] = dVar38;
    *(undefined4 *)((longlong)param_1 + 0x11c) = *(undefined4 *)((longlong)plVar25 + 0x11c);
    *(undefined1 *)((longlong)param_1 + 0xcc) = *(undefined1 *)((longlong)plVar25 + 0xcc);
    uVar20 = *(undefined8 *)((longlong)plVar25 + 0xdc);
    uVar9 = *(undefined8 *)((longlong)plVar25 + 0xe4);
    dVar38 = (double)plVar25[0x1e];
    param_1[0x1d] = (double)plVar25[0x1d];
    param_1[0x1e] = dVar38;
    *(undefined8 *)((longlong)param_1 + 0xdc) = uVar20;
    *(undefined8 *)((longlong)param_1 + 0xe4) = uVar9;
    *(int *)(param_1 + 0x1e) = *(int *)(param_1 + 0x1e) + 1;
    if (0 < (short)plVar25[4]) {
      lVar32 = 0;
      lVar29 = 0;
      do {
        dVar38 = param_1[0x11];
        plVar30 = (longlong *)((longlong)dVar38 + lVar32);
        lVar5 = plVar25[0x11];
        if (((*(byte *)((longlong)dVar38 + 9 + lVar32) & 0x24) != 0) ||
           (*(int *)((longlong)dVar38 + 0x20 + lVar32) != 0)) {
          FUN_140032b50(plVar30);
        }
        plVar19 = (longlong *)(lVar32 + lVar5);
        plVar30[6] = plVar19[6];
        lVar6 = *plVar19;
        lVar10 = plVar19[1];
        lVar11 = plVar19[2];
        lVar12 = plVar19[3];
        lVar13 = plVar19[5];
        plVar30[4] = plVar19[4];
        plVar30[5] = lVar13;
        plVar30[2] = lVar11;
        plVar30[3] = lVar12;
        *plVar30 = lVar6;
        plVar30[1] = lVar10;
        *(undefined2 *)(lVar5 + 8 + lVar32) = 1;
        *(undefined4 *)(lVar5 + 0x20 + lVar32) = 0;
        lVar29 = lVar29 + 1;
        lVar32 = lVar32 + 0x38;
      } while (lVar29 < (short)plVar25[4]);
    }
    *(undefined4 *)(plVar25 + 7) = 0;
    if ((*(int *)((longlong)plVar25 + 0x24) == 0x319c2973) ||
       (*(int *)((longlong)plVar25 + 0x24) == 0x2df20da3)) {
      FUN_14000ce70(plVar25,param_2,(longlong)param_3,param_4);
    }
    FUN_1400302c0(plVar25);
    plVar30 = (longlong *)*param_1;
    if (0 < (longlong)param_1[0x18]) {
      param_2 = param_1;
      FUN_14000cd20(plVar30,(longlong)param_1);
    }
    uVar14 = FUN_14000ce70((longlong *)param_1,param_2,(longlong)param_3,param_4);
    *(undefined4 *)((longlong)param_1 + 0x24) = 0x2df20da3;
    *(undefined4 *)(param_1 + 7) = 0;
    *(undefined2 *)((longlong)param_1 + 0xca) = 0xff02;
    param_1[8] = 0.0;
    param_1[6] = -NAN;
    *(undefined4 *)(param_1 + 9) = 0;
    param_1[0xb] = 0.0;
    if ((uVar14 != 0) || (*(char *)((longlong)plVar30 + 99) != '\0')) {
      param_2 = (double *)(ulonglong)uVar14;
      FUN_1400303b0(plVar30,uVar14);
    }
    local_94 = local_94 + 1;
    if (-1 < iVar18) {
      *(undefined1 *)((longlong)param_1 + 0xcd) = 1;
    }
    goto LAB_140008b20;
  }
  if (((uVar14 == 7) && (*(char *)((longlong)plVar30 + 99) == '\0')) &&
     (*(char *)((longlong)plVar30 + 100) == '\0')) {
    *(undefined1 *)((longlong)plVar30 + 99) = 1;
    if (0 < *(int *)((longlong)plVar30 + 0xe4)) {
      *(undefined4 *)(plVar30 + 0x33) = 1;
    }
    *(int *)(plVar30 + 0x34) = (int)plVar30[0x34] + 1;
    *(undefined2 *)((longlong)plVar30 + 0x1a4) = 0;
    if (plVar30[0x2c] != 0) {
      *(undefined4 *)(plVar30[0x2c] + 0x18) = 7;
    }
  }
  puVar7 = (ulonglong *)local_90[0x32];
  if (puVar7 == (ulonglong *)0x0) {
LAB_140009bb9:
    puVar22 = (undefined8 *)0x0;
  }
  else if (((~(uint)puVar7[1] & 0x202) == 0) && (*(char *)((longlong)puVar7 + 10) == '\x01')) {
    puVar22 = (undefined8 *)puVar7[2];
  }
  else {
    if (((uint)puVar7[1] & 1) != 0) goto LAB_140009bb9;
    puVar22 = (undefined8 *)FUN_140033110(puVar7,1);
  }
  plVar30 = (longlong *)param_1[0x16];
  if (plVar30 != (longlong *)0x0) {
    if (local_90[0x60] == 0) {
      if (plVar30 < (longlong *)local_90[0x3e]) {
        if ((longlong *)local_90[0x3c] <= plVar30) {
          *plVar30 = local_90[0x3b];
          local_90[0x3b] = (longlong)plVar30;
          goto LAB_140009c3a;
        }
        if ((longlong *)local_90[0x3d] <= plVar30) {
          *plVar30 = local_90[0x39];
          local_90[0x39] = (longlong)plVar30;
          goto LAB_140009c3a;
        }
      }
      if (DAT_14011ca28 != 0) {
        iVar18 = (*DAT_14011ca60)(plVar30);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar18;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(plVar30);
    }
    else {
      FUN_14001cf80((longlong)local_90,(ulonglong)plVar30);
    }
  }
LAB_140009c3a:
  if (*(char *)((longlong)local_90 + 99) == '\0') {
    if (puVar22 == (undefined8 *)0x0) {
      puVar23 = (undefined8 *)0x0;
    }
    else {
      lVar29 = FUN_1400d1d60((longlong)puVar22);
      puVar23 = FUN_14001cfd0((longlong)local_90,lVar29 + 1U);
      if (puVar23 == (undefined8 *)0x0) {
        puVar23 = (undefined8 *)0x0;
      }
      else {
        FUN_1400d2d90(puVar23,puVar22,lVar29 + 1U);
      }
    }
    param_1[0x16] = (double)puVar23;
    uVar14 = FUN_1400303b0(local_90,uVar14);
    *(uint *)(param_1 + 7) = uVar14;
    return uVar14;
  }
  param_1[0x16] = 0.0;
LAB_140009c52:
  *(undefined4 *)(param_1 + 7) = 7;
  return 7;
}

