
void FUN_1400c0ab0(longlong *param_1,ulonglong param_2,longlong *param_3,longlong param_4)

{
  char cVar1;
  uint uVar2;
  longlong *plVar3;
  ulonglong *puVar4;
  longlong *plVar5;
  bool bVar6;
  longlong lVar7;
  longlong lVar8;
  longlong lVar9;
  longlong lVar10;
  int iVar11;
  undefined8 *puVar12;
  longlong *plVar13;
  undefined8 uVar14;
  longlong lVar15;
  longlong lVar16;
  uint uVar17;
  char *pcVar18;
  uint *puVar19;
  ushort uVar20;
  ulonglong uVar21;
  byte bVar22;
  longlong lVar23;
  byte bVar24;
  byte bVar25;
  bool bVar26;
  undefined8 *local_70;
  longlong local_68;
  undefined8 *local_60;
  char *local_58;
  uint local_4c;
  longlong *local_48;
  
  plVar3 = *(longlong **)(*param_1 + 0x28);
  local_58 = (char *)0x0;
  local_70 = (undefined8 *)0x0;
  local_48 = (longlong *)0x0;
  puVar4 = (ulonglong *)*param_3;
  if (puVar4 == (ulonglong *)0x0) {
LAB_1400c0b20:
    puVar19 = (uint *)0x0;
  }
  else {
    uVar17 = ~(uint)puVar4[1];
    param_2 = (ulonglong)uVar17;
    if (((uVar17 & 0x202) == 0) && (*(char *)((longlong)puVar4 + 10) == '\x01')) {
      puVar19 = (uint *)puVar4[2];
    }
    else {
      if (((uint)puVar4[1] & 1) != 0) goto LAB_1400c0b20;
      param_2 = CONCAT71((uint7)(uint3)(uVar17 >> 8),1);
      puVar19 = (uint *)FUN_140033110(puVar4,1);
    }
  }
  puVar4 = (ulonglong *)param_3[1];
  if (puVar4 == (ulonglong *)0x0) {
LAB_1400c0b53:
    puVar12 = (undefined8 *)0x0;
  }
  else {
    uVar17 = ~(uint)puVar4[1];
    param_2 = (ulonglong)uVar17;
    if (((uVar17 & 0x202) == 0) && (*(char *)((longlong)puVar4 + 10) == '\x01')) {
      puVar12 = (undefined8 *)puVar4[2];
    }
    else {
      if (((uint)puVar4[1] & 1) != 0) goto LAB_1400c0b53;
      param_2 = CONCAT71((uint7)(uint3)(uVar17 >> 8),1);
      puVar12 = (undefined8 *)FUN_140033110(puVar4,1);
    }
  }
  if (puVar19 == (uint *)0x0) {
    puVar19 = (uint *)&DAT_1400fd294;
  }
  if (puVar12 == (undefined8 *)0x0) {
    puVar12 = (undefined8 *)&DAT_1400fd294;
  }
  if ((*(byte *)(plVar3 + 0x19) & 4) == 0) {
    iVar11 = (int)plVar3[5];
    if (iVar11 < *(int *)((longlong)plVar3 + 0xa4) + 2) {
      plVar13 = (longlong *)plVar3[4];
      if (0 < iVar11) {
        lVar15 = 0;
LAB_1400c0bac:
        lVar23 = 0;
        do {
          bVar22 = *(byte *)(plVar13[lVar15 * 4] + lVar23);
          if (bVar22 == *(byte *)((longlong)puVar12 + lVar23)) {
            if ((ulonglong)bVar22 == 0) goto LAB_1400c0c23;
          }
          else if ((&DAT_1400fd2b0)[bVar22] !=
                   (&DAT_1400fd2b0)[*(byte *)((longlong)puVar12 + lVar23)]) goto LAB_1400c0be5;
          lVar23 = lVar23 + 1;
        } while( true );
      }
LAB_1400c0ed6:
      local_60 = puVar12;
      if (plVar13 == plVar3 + 0x53) {
        plVar13 = FUN_14001cfd0((longlong)plVar3,0x60);
        if (plVar13 == (longlong *)0x0) {
          return;
        }
        plVar5 = (longlong *)plVar3[4];
        lVar15 = *plVar5;
        lVar23 = plVar5[1];
        lVar16 = plVar5[2];
        lVar7 = plVar5[3];
        lVar8 = plVar5[4];
        lVar9 = plVar5[5];
        lVar10 = plVar5[7];
        plVar13[6] = plVar5[6];
        plVar13[7] = lVar10;
        plVar13[4] = lVar8;
        plVar13[5] = lVar9;
        plVar13[2] = lVar16;
        plVar13[3] = lVar7;
        *plVar13 = lVar15;
        plVar13[1] = lVar23;
        goto LAB_1400c1388;
      }
      uVar21 = (longlong)iVar11 * 0x20 + 0x20;
      if (plVar13 == (longlong *)0x0) {
        plVar13 = FUN_14001cfd0((longlong)plVar3,uVar21);
LAB_1400c137c:
        if (plVar13 == (longlong *)0x0) {
          return;
        }
      }
      else {
        if ((longlong *)plVar3[0x3e] <= plVar13) {
LAB_1400c1371:
          plVar13 = FUN_14001d080((longlong)plVar3,plVar13,uVar21);
          goto LAB_1400c137c;
        }
        if (plVar13 < (longlong *)plVar3[0x3c]) {
          if ((plVar13 < (longlong *)plVar3[0x3d]) ||
             (*(ushort *)((longlong)plVar3 + 0x1a6) < uVar21)) goto LAB_1400c1371;
        }
        else if (0x80 < uVar21) goto LAB_1400c1371;
      }
LAB_1400c1388:
      plVar3[4] = (longlong)plVar13;
      lVar15 = (longlong)(int)plVar3[5];
      plVar13[lVar15 * 4 + 2] = 0;
      (plVar13 + lVar15 * 4 + 2)[1] = 0;
      plVar13[lVar15 * 4] = 0;
      (plVar13 + lVar15 * 4)[1] = 0;
      local_4c = *(uint *)((longlong)plVar3 + 0x4c);
      uVar14 = FUN_1400c1960(*(uint **)(*plVar3 + 0x18),puVar19,&local_4c,&local_68,&local_58,
                             &local_70);
      puVar12 = local_70;
      if ((int)uVar14 != 0) {
        if ((((int)uVar14 == 7) && (*(char *)((longlong)plVar3 + 99) == '\0')) &&
           (*(char *)((longlong)plVar3 + 100) == '\0')) {
          *(undefined1 *)((longlong)plVar3 + 99) = 1;
          if (0 < *(int *)((longlong)plVar3 + 0xe4)) {
            *(undefined4 *)(plVar3 + 0x33) = 1;
          }
          *(int *)(plVar3 + 0x34) = (int)plVar3[0x34] + 1;
          *(undefined2 *)((longlong)plVar3 + 0x1a4) = 0;
          if (plVar3[0x2c] != 0) {
            *(undefined4 *)(plVar3[0x2c] + 0x18) = 7;
          }
        }
        *(undefined4 *)((longlong)param_1 + 0x24) = 1;
        FUN_14000d980((longlong *)*param_1,local_70,-1,'\x01',(undefined *)0xffffffffffffffff);
        if (puVar12 == (undefined8 *)0x0) {
          return;
        }
        if (DAT_14011ca28 != 0) {
          iVar11 = (*DAT_14011ca60)(puVar12);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar11;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
                    /* WARNING: Could not recover jumptable at 0x0001400c148c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
        (*DAT_14011ca50)(puVar12);
        return;
      }
      plVar13 = plVar13 + lVar15 * 4;
      uVar17 = local_4c | 0x100;
      local_4c = local_4c | 0x100;
      uVar21 = FUN_140020ba0(local_68,local_58,(longlong)plVar3,plVar13 + 1,0,uVar17);
      uVar17 = (uint)uVar21;
      *(int *)(plVar3 + 5) = (int)plVar3[5] + 1;
      lVar15 = FUN_1400d1d60((longlong)local_60);
      puVar12 = FUN_14001cfd0((longlong)plVar3,lVar15 + 1U);
      if (puVar12 != (undefined8 *)0x0) {
        FUN_1400d2d90(puVar12,local_60,lVar15 + 1U);
      }
      *plVar13 = (longlong)puVar12;
      goto LAB_1400c0d62;
    }
    local_48 = (longlong *)FUN_140011980();
LAB_1400c0c94:
    uVar17 = 0;
LAB_1400c0c9b:
    if (local_48 == (longlong *)0x0) goto LAB_1400c0ffa;
  }
  else {
    uVar14 = FUN_1400020d0(&DAT_1400fd294,param_2,param_3,param_4);
    lVar15 = DAT_14011e840;
    if (DAT_14011e840 == 0 || (int)uVar14 != 0) {
      return;
    }
    while (iVar11 = strcmp("memdb",*(char **)(lVar15 + 0x18)), iVar11 != 0) {
      plVar13 = (longlong *)(lVar15 + 0x10);
      lVar15 = *plVar13;
      if (*plVar13 == 0) {
        return;
      }
    }
    lVar23 = plVar3[4];
    lVar16 = (ulonglong)*(byte *)((longlong)plVar3 + 0xc4) * 0x20;
    plVar13 = (longlong *)(lVar23 + lVar16);
    plVar5 = *(longlong **)(lVar23 + 8 + lVar16);
    local_68 = lVar15;
    if (plVar5 != (longlong *)0x0) {
      FUN_140032110(plVar5);
    }
    plVar13[1] = 0;
    plVar13[3] = 0;
    uVar21 = FUN_140020ba0(lVar15,"x",(longlong)plVar3,(undefined8 *)(lVar23 + lVar16 + 8),0,0x100);
    uVar17 = (uint)uVar21;
LAB_1400c0d62:
    *(undefined1 *)((longlong)plVar3 + 0x6b) = 0;
    if (uVar17 == 0) {
      lVar15 = FUN_1400c2060(plVar3,plVar13[1]);
      plVar13[3] = lVar15;
      uVar17 = 0;
      if (lVar15 == 0) {
        uVar17 = 7;
LAB_1400c10e5:
        bVar6 = false;
      }
      else {
        bVar6 = true;
        if ((*(char *)(lVar15 + 0x70) != '\0') && (*(char *)(lVar15 + 0x71) != (char)plVar3[0xc])) {
          local_48 = (longlong *)FUN_140011980();
          uVar17 = 1;
          goto LAB_1400c10e5;
        }
      }
      lVar15 = *(longlong *)plVar13[1];
      plVar5 = (longlong *)((longlong *)plVar13[1])[1];
      lVar23 = *plVar5;
      cVar1 = *(char *)(lVar23 + 0x10);
      if (cVar1 == '\0') {
        if ((*(longlong *)(lVar23 + 0x120) == 0) ||
           (*(char *)(*(longlong *)(lVar23 + 0x120) + 0x3f) != '\x02')) {
          *(undefined1 *)(lVar23 + 8) = *(undefined1 *)((longlong)plVar3 + 0x65);
        }
      }
      puVar12 = *(undefined8 **)(plVar3[4] + 8);
      if (puVar12 == (undefined8 *)0x0) {
        uVar20 = 0;
      }
      else {
        lVar16 = puVar12[1];
        *(undefined8 *)(lVar16 + 8) = *puVar12;
        uVar20 = *(ushort *)(lVar16 + 0x28) & 0xc;
      }
      *(ushort *)(plVar5 + 5) = uVar20 | (ushort)plVar5[5] & 0xfff3;
      uVar2 = *(uint *)(plVar3 + 6);
      plVar5[1] = lVar15;
      bVar26 = cVar1 == '\0';
      if (bVar26) {
        bVar22 = (uVar2 & 8) == 0 ^ 3;
        bVar24 = bVar22 * '\x04';
      }
      else {
        bVar22 = 0;
        bVar24 = 0;
      }
      bVar25 = 0xc;
      if ((uVar2 & 0x10) == 0) {
        bVar25 = bVar24;
      }
      *(bool *)(lVar23 + 0xb) = !bVar26;
      *(bool *)(lVar23 + 0xc) = bVar26;
      *(undefined1 *)(lVar23 + 0xd) = 0;
      *(byte *)(lVar23 + 0xe) = bVar22;
      if (cVar1 != '\0') {
        bVar25 = bVar24;
      }
      *(byte *)(lVar23 + 0xf) = bVar25 | bVar22;
      *(byte *)(lVar23 + 0x19) = *(byte *)(lVar23 + 0x19) & 0xfe | (uVar2 & 0x20) == 0;
      *(undefined1 *)(plVar13 + 2) = 3;
      if ((bVar6) && (uVar17 = 7, *plVar13 != 0)) {
        uVar17 = 0;
      }
    }
    else {
      if (uVar17 == 0x13) {
        local_48 = (longlong *)FUN_140011980();
        uVar17 = 1;
      }
      *(undefined1 *)(plVar13 + 2) = 3;
    }
    if (local_58 != (char *)0x0) {
      for (pcVar18 = local_58 + -4;
          (((pcVar18[3] != '\0' || (pcVar18[2] != '\0')) || (pcVar18[1] != '\0')) ||
          (*pcVar18 != '\0')); pcVar18 = pcVar18 + -1) {
      }
      if (DAT_14011ca28 != 0) {
        iVar11 = (*DAT_14011ca60)(pcVar18);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar11;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(pcVar18);
    }
    if (uVar17 == 0) {
      uVar17 = *(uint *)(plVar3 + 5);
      if (0 < (int)uVar17) {
        lVar15 = plVar3[4];
        if (uVar17 == 1) {
          uVar21 = 0;
        }
        else {
          plVar13 = (longlong *)(lVar15 + 0x28);
          uVar21 = 0;
          do {
            puVar12 = (undefined8 *)plVar13[-4];
            if (puVar12 != (undefined8 *)0x0) {
              *(undefined8 *)(puVar12[1] + 8) = *puVar12;
            }
            puVar12 = (undefined8 *)*plVar13;
            if (puVar12 != (undefined8 *)0x0) {
              *(undefined8 *)(puVar12[1] + 8) = *puVar12;
            }
            uVar21 = uVar21 + 2;
            plVar13 = plVar13 + 8;
          } while ((uVar17 & 0x7ffffffe) != uVar21);
          if ((uVar17 & 1) == 0) goto LAB_1400c1283;
        }
        puVar12 = *(undefined8 **)(lVar15 + 8 + uVar21 * 0x20);
        if (puVar12 != (undefined8 *)0x0) {
          *(undefined8 *)(puVar12[1] + 8) = *puVar12;
        }
      }
LAB_1400c1283:
      *(undefined1 *)((longlong)plVar3 + 0xc4) = 0;
      uVar2 = *(uint *)((longlong)plVar3 + 0x2c);
      *(uint *)((longlong)plVar3 + 0x2c) = uVar2 & 0xffffffef;
      if ((*(byte *)(plVar3 + 0x19) & 4) != 0) {
        return;
      }
      lVar15 = *(longlong *)(plVar3[4] + 0x18);
      *(undefined1 *)(plVar3 + 0xc) = *(undefined1 *)(lVar15 + 0x71);
      if ((*(byte *)(lVar15 + 0x72) & 1) != 0) {
LAB_1400c12d0:
        if (1 < (int)uVar17) {
          lVar15 = (ulonglong)uVar17 * 0x20 + -8;
          uVar21 = (ulonglong)uVar17;
          do {
            if (((*(byte *)(*(longlong *)(plVar3[4] + lVar15) + 0x72) & 1) == 0) &&
               (uVar17 = FUN_140043ae0(plVar3,(ulonglong)((int)uVar21 - 1),(ulonglong *)&local_48,
                                       (longlong *)0x0), uVar17 != 0)) goto LAB_1400c1326;
            lVar15 = lVar15 + -0x20;
            bVar6 = 2 < uVar21;
            uVar21 = uVar21 - 1;
          } while (bVar6);
        }
        if ((uVar2 & 1) == 0) {
          *(byte *)((longlong)plVar3 + 0x2c) = *(byte *)((longlong)plVar3 + 0x2c) & 0xfe;
          return;
        }
        return;
      }
      uVar17 = FUN_140043ae0(plVar3,0,(ulonglong *)&local_48,(longlong *)0x0);
      if (uVar17 == 0) {
        uVar17 = *(uint *)(plVar3 + 5);
        goto LAB_1400c12d0;
      }
LAB_1400c1326:
      bVar22 = *(byte *)(plVar3 + 0x19);
    }
    else {
      bVar22 = *(byte *)(plVar3 + 0x19);
    }
    if ((bVar22 & 4) != 0) goto LAB_1400c0c9b;
    lVar23 = (longlong)(int)plVar3[5] + -1;
    lVar15 = lVar23 * 0x20;
    plVar13 = *(longlong **)(plVar3[4] + 8 + lVar15);
    if (plVar13 != (longlong *)0x0) {
      FUN_140032110(plVar13);
      lVar16 = plVar3[4];
      *(undefined8 *)(lVar16 + 8 + lVar15) = 0;
      *(undefined8 *)(lVar16 + 0x18 + lVar15) = 0;
    }
    FUN_14000b960((longlong)plVar3);
    plVar13 = local_48;
    *(int *)(plVar3 + 5) = (int)lVar23;
    if ((uVar17 == 0xc0a) || (uVar17 == 7)) {
      if ((*(char *)((longlong)plVar3 + 99) == '\0') && (*(char *)((longlong)plVar3 + 100) == '\0'))
      {
        *(undefined1 *)((longlong)plVar3 + 99) = 1;
        if (0 < *(int *)((longlong)plVar3 + 0xe4)) {
          *(undefined4 *)(plVar3 + 0x33) = 1;
        }
        *(int *)(plVar3 + 0x34) = (int)plVar3[0x34] + 1;
        *(undefined2 *)((longlong)plVar3 + 0x1a4) = 0;
        if (plVar3[0x2c] != 0) {
          *(undefined4 *)(plVar3[0x2c] + 0x18) = 7;
        }
      }
      if (local_48 != (longlong *)0x0) {
        if (plVar3[0x60] == 0) {
          if (local_48 < (longlong *)plVar3[0x3e]) {
            if (local_48 < (longlong *)plVar3[0x3c]) {
              if (local_48 < (longlong *)plVar3[0x3d]) goto LAB_1400c151d;
              *local_48 = plVar3[0x39];
              plVar3[0x39] = (longlong)local_48;
            }
            else {
              *local_48 = plVar3[0x3b];
              plVar3[0x3b] = (longlong)local_48;
            }
          }
          else {
LAB_1400c151d:
            if (DAT_14011ca28 != 0) {
              iVar11 = (*DAT_14011ca60)(local_48);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar11;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(plVar13);
          }
        }
        else {
          FUN_14001cf80((longlong)plVar3,(ulonglong)local_48);
        }
      }
      local_48 = (longlong *)FUN_140011980();
      goto LAB_1400c0c9b;
    }
    if (local_48 == (longlong *)0x0) {
      local_48 = (longlong *)FUN_140011980();
      goto LAB_1400c0c9b;
    }
  }
  *(undefined4 *)((longlong)param_1 + 0x24) = 1;
  FUN_14000d980((longlong *)*param_1,local_48,-1,'\x01',(undefined *)0xffffffffffffffff);
  plVar13 = local_48;
  if (local_48 == (longlong *)0x0) goto LAB_1400c0ffa;
  if (plVar3 != (longlong *)0x0) {
    if (plVar3[0x60] != 0) {
      FUN_14001cf80((longlong)plVar3,(ulonglong)local_48);
      goto LAB_1400c0ffa;
    }
    if (local_48 < (longlong *)plVar3[0x3e]) {
      if ((longlong *)plVar3[0x3c] <= local_48) {
        *local_48 = plVar3[0x3b];
        plVar3[0x3b] = (longlong)local_48;
        goto LAB_1400c0ffa;
      }
      if ((longlong *)plVar3[0x3d] <= local_48) {
        *local_48 = plVar3[0x39];
        plVar3[0x39] = (longlong)local_48;
        goto LAB_1400c0ffa;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar11 = (*DAT_14011ca60)(local_48);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar11;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(plVar13);
LAB_1400c0ffa:
  if (uVar17 != 0) {
    *(uint *)((longlong)param_1 + 0x24) = uVar17;
    if ((*(byte *)((longlong *)*param_1 + 1) & 1) != 0) {
      if (uVar17 == 0x204) {
        pcVar18 = "abort due to ROLLBACK";
      }
      else if (uVar17 == 0x65) {
        pcVar18 = "no more rows available";
      }
      else if (uVar17 == 100) {
        pcVar18 = "another row available";
      }
      else {
        uVar17 = uVar17 & 0xff;
        pcVar18 = "unknown error";
        if ((uVar17 < 0x1d) && ((0x1410004UL >> ((ulonglong)uVar17 & 0x3f) & 1) == 0)) {
          pcVar18 = (&PTR_s_not_an_error_1401084f0)[uVar17];
        }
      }
      FUN_14000d980((longlong *)*param_1,(undefined8 *)pcVar18,-1,'\x01',(undefined *)0x0);
    }
  }
  return;
LAB_1400c0be5:
  if (lVar15 == 0) {
    lVar23 = 0;
    do {
      bVar22 = (&DAT_1400ff83a)[lVar23];
      if (bVar22 == *(byte *)((longlong)puVar12 + lVar23)) {
        if ((ulonglong)bVar22 == 0) goto LAB_1400c0c23;
      }
      else if ((&DAT_1400fd2b0)[bVar22] != (&DAT_1400fd2b0)[*(byte *)((longlong)puVar12 + lVar23)])
      break;
      lVar23 = lVar23 + 1;
    } while( true );
  }
  lVar15 = lVar15 + 1;
  if (lVar15 == iVar11) goto LAB_1400c0ed6;
  goto LAB_1400c0bac;
LAB_1400c0c23:
  local_48 = (longlong *)FUN_140011980();
  goto LAB_1400c0c94;
}

