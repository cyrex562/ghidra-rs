
ulonglong FUN_14000ae00(uint *param_1,ulonglong param_2,uint *param_3,longlong *param_4)

{
  ushort uVar1;
  undefined4 uVar2;
  longlong *plVar3;
  undefined8 *puVar4;
  char cVar5;
  byte bVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  uint uVar10;
  short sVar11;
  longlong *plVar12;
  uint *puVar13;
  char *pcVar14;
  uint uVar15;
  longlong lVar16;
  uint uVar17;
  undefined1 *puVar18;
  longlong lVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  undefined1 auVar22 [16];
  longlong local_80;
  uint *local_78;
  uint *local_70;
  longlong local_68;
  uint local_60;
  uint local_5c;
  
  uVar10 = (uint)param_2;
  uVar21 = param_2 & 0xffffffff;
  lVar16 = *(longlong *)param_1;
  plVar3 = *(longlong **)(param_1 + 2);
  lVar19 = *plVar3;
  plVar3[1] = lVar16;
  if (((char)param_1[4] == '\x02') ||
     (puVar13 = (uint *)CONCAT71((int7)(param_2 >> 8),uVar10 == 0),
     uVar10 == 0 && (char)param_1[4] == '\x01')) {
LAB_14000b5ef:
    if (param_3 != (uint *)0x0) {
      uVar9 = *(uint *)(*(longlong *)(plVar3[3] + 0x50) + 0x28);
      *param_3 = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18;
    }
    if (uVar10 == 0) {
      return 0;
    }
    if (*(int *)(*(longlong *)param_1 + 0x2e8) <= *(int *)(lVar19 + 0x80)) {
      return 0;
    }
    if (*(char *)(lVar19 + 10) == '\0') {
      return 0;
    }
    uVar10 = FUN_14002bea0(lVar19,*(int *)(*(longlong *)param_1 + 0x2e8));
    return (ulonglong)uVar10;
  }
  if (((*(byte *)(lVar16 + 0x33) & 2) != 0) && (*(char *)(lVar19 + 0x12) == '\0')) {
    *(byte *)(plVar3 + 5) = *(byte *)(plVar3 + 5) & 0xfe;
  }
  uVar1 = *(ushort *)(plVar3 + 5);
  if ((uVar10 != 0) && ((uVar1 & 1) != 0)) {
    return 8;
  }
  if (uVar10 == 0) {
    if (-1 < (char)uVar1) goto LAB_14000aecc;
  }
  else if ((-1 < (char)uVar1) && (*(char *)((longlong)plVar3 + 0x24) != '\x02')) {
    if (1 < (int)uVar10) {
      for (puVar4 = (undefined8 *)plVar3[0xf]; puVar4 != (undefined8 *)0x0;
          puVar4 = (undefined8 *)puVar4[2]) {
        puVar13 = (uint *)*puVar4;
        if (puVar13 != param_1) goto LAB_14000aebc;
      }
    }
    goto LAB_14000aecc;
  }
  puVar13 = (uint *)plVar3[0x10];
LAB_14000aebc:
  if (*(longlong *)puVar13 != 0) {
    return 0x106;
  }
LAB_14000aecc:
  if (*(char *)((longlong)param_1 + 0x11) != '\0') {
    if (((uVar1 & 0x40) != 0) && ((uint *)plVar3[0x10] != param_1)) {
      return 0x106;
    }
    for (plVar12 = (longlong *)plVar3[0xf]; plVar12 != (longlong *)0x0;
        plVar12 = (longlong *)plVar12[2]) {
      if ((((uint *)*plVar12 != param_1) && ((int)plVar12[1] == 1)) &&
         (*(char *)((longlong)plVar12 + 0xc) != '\x01')) {
        return 0x106;
      }
    }
  }
  *(ushort *)(plVar3 + 5) = uVar1 & 0xffef;
  if ((int)plVar3[8] == 0) {
    *(ushort *)(plVar3 + 5) = uVar1 | 0x10;
  }
  uVar20 = 0;
  local_78 = param_3;
  local_70 = param_1;
  local_68 = lVar19;
  local_5c = uVar10;
LAB_14000af50:
  uVar9 = (uint)uVar20;
  if (plVar3[3] == 0) {
LAB_14000afc3:
    uVar10 = FUN_14002afa0((longlong *)*plVar3);
    if (uVar10 != 0) {
LAB_14000b17b:
      uVar20 = (ulonglong)uVar10;
      goto LAB_14000b49a;
    }
    param_3 = (uint *)&local_80;
    param_4 = (longlong *)0x0;
    uVar10 = (**(code **)(*plVar3 + 0x108))(*plVar3,1);
    if (uVar10 != 0) goto LAB_14000b17b;
    param_3 = *(uint **)(local_80 + 0x10);
    if (param_3[1] == 1) {
      pcVar14 = *(char **)(param_3 + 0x14);
    }
    else {
      pcVar14 = *(char **)(local_80 + 8);
      *(char **)(param_3 + 0x14) = pcVar14;
      *(longlong *)(param_3 + 0x1c) = local_80;
      *(longlong **)(param_3 + 0x12) = plVar3;
      param_3[1] = 1;
      *(undefined1 *)((longlong)param_3 + 9) = 100;
    }
    uVar10 = *(uint *)(pcVar14 + 0x1c);
    uVar9 = uVar10 >> 0x18 | (uVar10 & 0xff0000) >> 8 | (uVar10 & 0xff00) << 8 | uVar10 << 0x18;
    uVar10 = *(uint *)((longlong *)*plVar3 + 4);
    if ((uVar9 == 0) || (*(int *)(pcVar14 + 0x18) != *(int *)(pcVar14 + 0x5c))) {
      uVar9 = uVar10;
    }
    if ((*(byte *)(plVar3[1] + 0x33) & 2) != 0) {
      uVar9 = 0;
    }
    if (uVar9 == 0) {
      uVar7 = *(uint *)(plVar3 + 7);
LAB_14000b278:
      puVar13 = (uint *)0x80808081;
      iVar8 = (uVar7 * 0x40 - 0x300) / 0xff - 0x17;
      *(ushort *)((longlong)plVar3 + 0x2a) = (ushort)iVar8;
      sVar11 = (short)((uVar7 * 0x20 - 0x180) / 0xff) + -0x17;
      *(short *)((longlong)plVar3 + 0x2c) = sVar11;
      *(short *)((longlong)plVar3 + 0x2e) = (short)uVar7 + -0x23;
      *(short *)(plVar3 + 6) = sVar11;
      if (0x7e < (ushort)iVar8) {
        iVar8 = 0x7f;
      }
      *(char *)((longlong)plVar3 + 0x25) = (char)iVar8;
      plVar3[3] = (longlong)param_3;
      *(uint *)(plVar3 + 8) = uVar9;
      uVar9 = 0;
      uVar21 = (ulonglong)local_5c;
      param_1 = local_70;
      goto LAB_14000af5a;
    }
    auVar22[0] = -(*pcVar14 == 'S');
    auVar22[1] = -(pcVar14[1] == 'Q');
    auVar22[2] = -(pcVar14[2] == 'L');
    auVar22[3] = -(pcVar14[3] == 'i');
    auVar22[4] = -(pcVar14[4] == 't');
    auVar22[5] = -(pcVar14[5] == 'e');
    auVar22[6] = -(pcVar14[6] == ' ');
    auVar22[7] = -(pcVar14[7] == 'f');
    auVar22[8] = -(pcVar14[8] == 'o');
    auVar22[9] = -(pcVar14[9] == 'r');
    auVar22[10] = -(pcVar14[10] == 'm');
    auVar22[0xb] = -(pcVar14[0xb] == 'a');
    auVar22[0xc] = -(pcVar14[0xc] == 't');
    auVar22[0xd] = -(pcVar14[0xd] == ' ');
    auVar22[0xe] = -(pcVar14[0xe] == '3');
    auVar22[0xf] = -(pcVar14[0xf] == '\0');
    uVar20 = 0x1a;
    if ((ushort)((ushort)(SUB161(auVar22 >> 7,0) & 1) | (ushort)(SUB161(auVar22 >> 0xf,0) & 1) << 1
                 | (ushort)(SUB161(auVar22 >> 0x17,0) & 1) << 2 |
                 (ushort)(SUB161(auVar22 >> 0x1f,0) & 1) << 3 |
                 (ushort)(SUB161(auVar22 >> 0x27,0) & 1) << 4 |
                 (ushort)(SUB161(auVar22 >> 0x2f,0) & 1) << 5 |
                 (ushort)(SUB161(auVar22 >> 0x37,0) & 1) << 6 |
                 (ushort)(SUB161(auVar22 >> 0x3f,0) & 1) << 7 |
                 (ushort)(SUB161(auVar22 >> 0x47,0) & 1) << 8 |
                 (ushort)(SUB161(auVar22 >> 0x4f,0) & 1) << 9 |
                 (ushort)(SUB161(auVar22 >> 0x57,0) & 1) << 10 |
                 (ushort)(SUB161(auVar22 >> 0x5f,0) & 1) << 0xb |
                 (ushort)(SUB161(auVar22 >> 0x67,0) & 1) << 0xc |
                 (ushort)(SUB161(auVar22 >> 0x6f,0) & 1) << 0xd |
                 (ushort)(SUB161(auVar22 >> 0x77,0) & 1) << 0xe | (ushort)(auVar22[0xf] >> 7) << 0xf
                ) == 0xffff) {
      if (2 < (byte)pcVar14[0x12]) {
        *(byte *)(plVar3 + 5) = *(byte *)(plVar3 + 5) | 1;
      }
      if (2 < (byte)pcVar14[0x13]) goto LAB_14000b3f5;
      if ((pcVar14[0x13] == 2) && ((*(byte *)(plVar3 + 5) & 0x20) == 0)) {
        local_60 = 0;
        puVar13 = &local_60;
        uVar7 = FUN_14002b6a0((longlong *)*plVar3,puVar13);
        if (uVar7 != 0) {
          uVar20 = (ulonglong)uVar7;
          goto LAB_14000b3f5;
        }
        if (local_60 != 0) goto LAB_14000b0d0;
        FUN_14002b730((longlong)param_3);
LAB_14000afb0:
        lVar19 = local_68;
        param_1 = local_70;
        if (plVar3[3] != 0) goto LAB_14000b2e9;
        goto LAB_14000afc3;
      }
LAB_14000b0d0:
      if ((((pcVar14[0x17] == ' ' && *(short *)(pcVar14 + 0x15) == 0x2040) &&
           (uVar17 = (uint)(byte)pcVar14[0x11] * 0x10000 + (uint)(byte)pcVar14[0x10] * 0x100,
           (((uint)(byte)pcVar14[0x10] * 0x100 + (uint)(byte)pcVar14[0x11] * 0x10000) - 1 & uVar17)
           == 0)) && (uVar17 < 0x10001)) && (0x100 < uVar17)) {
        *(byte *)(plVar3 + 5) = *(byte *)(plVar3 + 5) | 2;
        uVar15 = (uint)(byte)pcVar14[0x14];
        uVar7 = uVar17 - uVar15;
        if (uVar17 == *(uint *)((longlong)plVar3 + 0x34)) {
          if (((*(uint *)(plVar3[1] + 0x30) & 0x10000001) == 1) || (uVar9 <= uVar10)) {
            if (0x1df < uVar7) {
              *(uint *)((longlong)plVar3 + 0x34) = uVar17;
              *(uint *)(plVar3 + 7) = uVar7;
              *(bool *)((longlong)plVar3 + 0x21) = *(int *)(pcVar14 + 0x34) != 0;
              *(bool *)((longlong)plVar3 + 0x22) = *(int *)(pcVar14 + 0x40) != 0;
              lVar19 = local_68;
              goto LAB_14000b278;
            }
          }
          else {
            uVar20 = 0xb;
            param_4 = (longlong *)0x10cb5;
            FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                          0x10cb5);
          }
          goto LAB_14000b3f5;
        }
        FUN_14002b730((longlong)param_3);
        *(uint *)(plVar3 + 7) = uVar7;
        *(uint *)((longlong)plVar3 + 0x34) = uVar17;
        FUN_14002b7c0((longlong)plVar3);
        puVar13 = (uint *)((longlong)plVar3 + 0x34);
        param_3 = (uint *)(ulonglong)uVar15;
        uVar20 = FUN_140021d10(*plVar3,puVar13,uVar15);
        uVar21 = (ulonglong)local_5c;
        if ((int)uVar20 == 0) goto LAB_14000afb0;
        uVar20 = uVar20 & 0xffffffff;
        lVar19 = local_68;
        param_1 = local_70;
        goto LAB_14000b49a;
      }
    }
LAB_14000b3f5:
    FUN_14002b730((longlong)param_3);
    plVar3[3] = 0;
    uVar21 = (ulonglong)local_5c;
    lVar19 = local_68;
    param_1 = local_70;
    goto LAB_14000b49a;
  }
  goto LAB_14000af5a;
LAB_14000b2e9:
  uVar9 = 0;
LAB_14000af5a:
  uVar10 = (uint)uVar21;
  if ((uVar10 == 0) || (uVar9 != 0)) {
LAB_14000b48f:
    uVar20 = (ulonglong)uVar9;
    if (uVar9 == 0) {
      if (((char)param_1[4] == '\0') &&
         (*(int *)((longlong)plVar3 + 0x3c) = *(int *)((longlong)plVar3 + 0x3c) + 1,
         *(char *)((longlong)param_1 + 0x11) != '\0')) {
        *(undefined1 *)(param_1 + 0xf) = 1;
        *(longlong *)(param_1 + 0x10) = plVar3[0xf];
        plVar3[0xf] = (longlong)(param_1 + 0xc);
      }
      bVar6 = 2 - (uVar10 == 0);
      *(byte *)(param_1 + 4) = bVar6;
      if (*(byte *)((longlong)plVar3 + 0x24) < bVar6) {
        *(byte *)((longlong)plVar3 + 0x24) = bVar6;
      }
      param_3 = local_78;
      if (uVar10 != 0) {
        lVar16 = plVar3[3];
        plVar3[0x10] = (longlong)param_1;
        *(ushort *)(plVar3 + 5) = (ushort)(1 < (int)uVar10) << 6 | (ushort)plVar3[5] & 0xffbf;
        uVar9 = *(uint *)(*(longlong *)(lVar16 + 0x50) + 0x1c);
        if (*(uint *)(plVar3 + 8) !=
            (uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18)) {
          uVar9 = FUN_14000bb90(*(longlong *)(lVar16 + 0x70),puVar13,local_78,param_4);
          if (uVar9 != 0) {
            return (ulonglong)uVar9;
          }
          uVar9 = *(uint *)(plVar3 + 8);
          *(uint *)(*(longlong *)(lVar16 + 0x50) + 0x1c) =
               uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18;
          param_3 = local_78;
        }
      }
      goto LAB_14000b5ef;
    }
  }
  else {
    uVar20 = 8;
    if ((*(byte *)(plVar3 + 5) & 1) == 0) {
      uVar9 = *(uint *)(lVar19 + 0x30);
      if (uVar9 == 0) {
        *(bool *)(lVar19 + 0x1a) = *(char *)(*(longlong *)param_1 + 0x62) == '\x02';
        if (*(char *)(lVar19 + 0x15) == '\x01') {
          lVar16 = *(longlong *)(lVar19 + 0x120);
          if (lVar16 == 0) {
            bVar6 = *(byte *)(lVar19 + 0x16);
            if ((bVar6 < 6) && ((0x23U >> (bVar6 & 0x1f) & 1) != 0)) {
              if (*(char *)(lVar19 + 0x11) == '\0') {
                puVar13 = (uint *)0x2;
                uVar9 = (**(code **)(**(longlong **)(lVar19 + 0x48) + 0x38))();
                if (uVar9 != 0) goto LAB_14000af87;
                bVar6 = *(byte *)(lVar19 + 0x16);
              }
              if (bVar6 != 5) {
                *(undefined1 *)(lVar19 + 0x16) = 2;
              }
            }
            if (1 < (int)uVar10) {
              do {
                if ((3 < *(byte *)(lVar19 + 0x16)) && (*(byte *)(lVar19 + 0x16) != 5))
                goto LAB_14000b46f;
                if (*(char *)(lVar19 + 0x11) != '\0') {
LAB_14000b46b:
                  *(undefined1 *)(lVar19 + 0x16) = 4;
                  goto LAB_14000b46f;
                }
                puVar13 = (uint *)0x4;
                uVar9 = (**(code **)(**(longlong **)(lVar19 + 0x48) + 0x38))();
                if (uVar9 != 5) {
                  if (uVar9 == 0) goto LAB_14000b46b;
                  goto LAB_14000af87;
                }
                iVar8 = (**(code **)(lVar19 + 0xe0))(*(undefined8 *)(lVar19 + 0xe8));
                uVar20 = 5;
              } while (iVar8 != 0);
              goto LAB_14000b49a;
            }
          }
          else {
            if ((*(char *)(lVar19 + 8) != '\0') && (*(char *)(lVar16 + 0x3f) == '\0')) {
              puVar18 = (undefined1 *)(lVar16 + 0x3f);
              if ((*(byte *)(lVar19 + 0x16) < 4) || (*(byte *)(lVar19 + 0x16) == 5)) {
                if (*(char *)(lVar19 + 0x11) != '\0') {
                  *(undefined1 *)(lVar19 + 0x16) = 4;
                  goto LAB_14000b1d7;
                }
                puVar13 = (uint *)0x4;
                uVar9 = (**(code **)(**(longlong **)(lVar19 + 0x48) + 0x38))();
                if (uVar9 != 0) goto LAB_14000af87;
                lVar16 = *(longlong *)(lVar19 + 0x120);
                puVar18 = (undefined1 *)(lVar16 + 0x3f);
                cVar5 = *(char *)(lVar16 + 0x3f);
                *(undefined1 *)(lVar19 + 0x16) = 4;
                if (cVar5 == '\0') goto LAB_14000b1d7;
              }
              else {
LAB_14000b1d7:
                param_3 = (uint *)0x1;
                param_4 = (longlong *)0x5;
                (**(code **)(**(longlong **)(lVar16 + 8) + 0x70))();
                lVar16 = *(longlong *)(lVar19 + 0x120);
              }
              *puVar18 = 1;
            }
            if (*(char *)(lVar16 + 0x42) != '\0') goto LAB_14000b49a;
            if (*(char *)(lVar16 + 0x3f) == '\0') {
              puVar13 = (uint *)0x0;
              param_3 = (uint *)0x1;
              param_4 = (longlong *)0xa;
              uVar9 = (**(code **)(**(longlong **)(lVar16 + 8) + 0x70))();
              if (uVar9 != 0) goto LAB_14000af87;
            }
            *(undefined1 *)(lVar16 + 0x40) = 1;
            puVar13 = (uint *)**(undefined8 **)(lVar16 + 0x30);
            param_3 = (uint *)0x30;
            iVar8 = FUN_1400d1db0(lVar16 + 0x48,(longlong)puVar13,0x30);
            if (iVar8 != 0) {
              if (*(char *)(lVar16 + 0x3f) == '\0') {
                param_3 = (uint *)0x1;
                param_4 = (longlong *)0x9;
                (**(code **)(**(longlong **)(lVar16 + 8) + 0x70))(*(longlong **)(lVar16 + 8),0);
              }
              *(undefined1 *)(lVar16 + 0x40) = 0;
              goto LAB_14000b259;
            }
          }
LAB_14000b46f:
          *(undefined1 *)(lVar19 + 0x15) = 2;
          uVar2 = *(undefined4 *)(lVar19 + 0x20);
          *(undefined4 *)(lVar19 + 0x2c) = uVar2;
          *(undefined4 *)(lVar19 + 0x28) = uVar2;
          *(undefined4 *)(lVar19 + 0x24) = uVar2;
          *(undefined8 *)(lVar19 + 0x60) = 0;
        }
      }
      else {
LAB_14000af87:
        if (uVar9 == 0x205) {
LAB_14000b259:
          cVar5 = *(char *)((longlong)plVar3 + 0x24);
          uVar20 = (ulonglong)((uint)(cVar5 != '\0') << 9 | 5);
          goto LAB_14000b49f;
        }
        if (uVar9 != 0) goto LAB_14000b48f;
      }
      uVar9 = FUN_14002ada0((longlong)plVar3,puVar13,param_3,param_4);
      goto LAB_14000b48f;
    }
  }
LAB_14000b49a:
  cVar5 = *(char *)((longlong)plVar3 + 0x24);
LAB_14000b49f:
  if ((cVar5 == '\0') && (lVar16 = plVar3[3], lVar16 != 0)) {
    plVar3[3] = 0;
    FUN_14002b730(lVar16);
  }
  if ((char)uVar20 != '\x05') {
    return uVar20;
  }
  if (*(char *)((longlong)plVar3 + 0x24) != '\0') {
    return uVar20;
  }
  lVar16 = plVar3[1];
  if (*(code **)(lVar16 + 0x280) == (code *)0x0) {
    return uVar20;
  }
  puVar13 = (uint *)(ulonglong)*(uint *)(lVar16 + 0x290);
  if ((int)*(uint *)(lVar16 + 0x290) < 0) {
    return uVar20;
  }
  iVar8 = (**(code **)(lVar16 + 0x280))(*(undefined8 *)(lVar16 + 0x288));
  if (iVar8 == 0) {
    *(undefined4 *)(lVar16 + 0x290) = 0xffffffff;
    return uVar20;
  }
  *(int *)(lVar16 + 0x290) = *(int *)(lVar16 + 0x290) + 1;
  goto LAB_14000af50;
}

