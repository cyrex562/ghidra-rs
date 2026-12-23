
undefined1 __cdecl __fixtfei(uchar *param_1,uint param_2,float16 param_3)

{
  short sVar1;
  uint uVar2;
  undefined1 auVar3 [15];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined8 uVar8;
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [15];
  undefined1 auVar12 [15];
  undefined1 auVar13 [15];
  undefined1 auVar14 [15];
  byte bVar15;
  ushort uVar16;
  byte bVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  int *piVar21;
  uint uVar22;
  int iVar23;
  uint uVar24;
  int iVar25;
  uchar *puVar26;
  uint uVar27;
  uint uVar28;
  long64 lVar29;
  uint in_stack_0000001c;
  uint in_stack_00000020;
  undefined4 in_stack_ffffff38;
  undefined4 in_stack_ffffff3c;
  undefined8 in_stack_ffffff50;
  int in_stack_ffffff58;
  uint local_a4;
  float16 *local_a0;
  uint local_94;
  uint local_80;
  uint local_7c;
  uint local_78;
  uint local_74;
  uint local_70;
  float16 *local_6c;
  undefined4 local_60;
  undefined4 local_5c;
  undefined4 local_58;
  uint local_54;
  undefined4 local_50;
  undefined4 uStack_4c;
  undefined4 uStack_48;
  undefined4 uStack_44;
  uint local_40;
  float16 *local_3c;
  uint local_38 [2];
  undefined1 local_30 [8];
  uint local_28;
  
  if (param_2 == 0) {
    uVar22 = 1;
  }
  else {
    uVar16 = (short)((param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar16 != 0) {
      for (; uVar16 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar17 = 0x1f;
    if (uVar16 != 0) {
      bVar17 = (byte)sVar1;
    }
    uVar27 = 1 << (0x10 - (bVar17 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar22 = 8;
    if (uVar27 < 8) {
      uVar22 = uVar27;
    }
  }
  uVar22 = -uVar22 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0)
                              ) - 1) + uVar22 & 0xffff;
  uVar27 = uVar22 >> 2;
  uVar8 = SUB168((undefined1  [16])param_3 >> 0x40,0);
  switch(uVar27) {
  case 0:
    break;
  case 1:
    auVar7._8_4_ = in_stack_0000001c;
    auVar7._0_8_ = uVar8;
    auVar7._12_4_ = in_stack_00000020;
    param_3._8_4_ = __fixtfsi((float16)auVar7);
    *(uint *)param_1 = param_3._8_4_;
    break;
  case 2:
    auVar9._8_4_ = in_stack_0000001c;
    auVar9._0_8_ = uVar8;
    auVar9._12_4_ = in_stack_00000020;
    lVar29 = __fixtfdi((float16)auVar9);
    param_3._8_4_ = (uint)lVar29;
    *(long64 *)param_1 = lVar29;
    break;
  case 3:
    auVar5._4_4_ = in_stack_ffffff3c;
    auVar5._0_4_ = in_stack_ffffff38;
    auVar5._8_4_ = param_3._8_4_;
    auVar5._12_4_ = param_3._12_4_;
    __fixtfti((ulong128 *)local_30,(float16)auVar5);
    *(undefined4 *)param_1 = local_30._0_4_;
    *(undefined4 *)(param_1 + 4) = local_30._4_4_;
    *(uint *)(param_1 + 8) = local_28;
    param_3._8_4_ = local_28;
    break;
  case 4:
    auVar4._4_4_ = in_stack_ffffff3c;
    auVar4._0_4_ = in_stack_ffffff38;
    auVar4._8_4_ = param_3._8_4_;
    auVar4._12_4_ = param_3._12_4_;
    __fixtfti((ulong128 *)&local_60,(float16)auVar4);
    *(undefined4 *)param_1 = local_60;
    *(undefined4 *)(param_1 + 4) = local_5c;
    *(undefined4 *)(param_1 + 8) = local_58;
    *(uint *)(param_1 + 0xc) = local_54;
    param_3._8_4_ = local_54;
    break;
  default:
    if ((~(in_stack_00000020 >> 0x10) & 0x7fff) == 0) {
      local_a0 = param_3._12_4_;
      local_94 = in_stack_00000020;
      iVar23 = 0;
    }
    else {
      uVar18 = in_stack_00000020 >> 0x10 & 0x7fff;
      if (uVar18 == 0) {
        if (((in_stack_00000020 & 0xffff) == 0 && param_3._12_4_ == (float16 *)0x0) &&
            (param_3._8_4_ == 0 && in_stack_0000001c == 0)) {
          iVar23 = 0;
          local_a0 = param_3._12_4_;
          local_94 = in_stack_00000020;
        }
        else {
          uVar19 = in_stack_00000020 << 0x10 | in_stack_0000001c >> 0x10;
          uVar18 = 0x1f;
          if (uVar19 != 0) {
            for (; uVar19 >> uVar18 == 0; uVar18 = uVar18 - 1) {
            }
          }
          uVar20 = in_stack_0000001c << 0x10 | (uint)param_3._12_4_ >> 0x10;
          uVar28 = 0x1f;
          if (uVar20 != 0) {
            for (; uVar20 >> uVar28 == 0; uVar28 = uVar28 - 1) {
            }
          }
          uVar28 = uVar28 ^ 0x1f | 0x20;
          if (uVar19 != 0) {
            uVar28 = uVar18 ^ 0x1f;
          }
          uVar24 = (int)param_3._12_4_ << 0x10 | param_3._8_4_ >> 0x10;
          uVar18 = 0x1f;
          if (param_3._8_4_ << 0x10 != 0) {
            for (; (param_3._8_4_ << 0x10) >> uVar18 == 0; uVar18 = uVar18 - 1) {
            }
          }
          uVar2 = 0x1f;
          if (uVar24 != 0) {
            for (; uVar24 >> uVar2 == 0; uVar2 = uVar2 - 1) {
            }
          }
          uVar18 = uVar18 ^ 0x1f | 0x20;
          if (uVar24 != 0) {
            uVar18 = uVar2 ^ 0x1f;
          }
          uVar18 = uVar18 | 0x40;
          if (uVar20 != 0 || uVar19 != 0) {
            uVar18 = uVar28;
          }
          uVar16 = CONCAT11((char)uVar18,(char)uVar18 + '\x01') & 0x7fff;
          local_40 = param_3._8_4_;
          local_50 = 0;
          uStack_4c = 0;
          uStack_48 = 0;
          uStack_44 = 0;
          local_3c = param_3._12_4_;
          bVar17 = (byte)uVar16;
          iVar23 = (int)(char)-(bVar17 >> 3 & 0xc);
          local_a0 = (float16 *)
                     (*(int *)((int)local_38 + iVar23 + -4) << (bVar17 & 0x1f) |
                     *(uint *)((int)local_38 + iVar23 + -8) >> 0x20 - (bVar17 & 0x1f));
          local_94 = (*(int *)((int)local_38 + iVar23 + 4) << (bVar17 & 0x1f) |
                     *(uint *)((int)local_38 + iVar23) >> 0x20 - (bVar17 & 0x1f)) & 0xffff;
          if (0x6e < (byte)(uVar16 >> 8)) {
            local_94 = 0;
            local_a0 = (float16 *)0x0;
          }
          local_94 = (in_stack_00000020 & 0x80000000) + 0x3ffe0000 + local_94;
          iVar23 = -0x3ffe - uVar18;
        }
      }
      else {
        iVar23 = uVar18 - 0x3ffe;
        local_a0 = param_3._12_4_;
        local_94 = in_stack_00000020 & 0x8000ffff | 0x3ffe0000;
      }
    }
    iVar25 = (iVar23 == uVar22 * 8) + 0x71;
    uVar19 = iVar23 - iVar25;
    uVar18 = 0;
    if (0 < (int)uVar19) {
      in_stack_ffffff3c = 0x430377;
      auVar10._4_4_ = iVar25;
      auVar10._0_4_ = local_94;
      auVar10._8_8_ = in_stack_ffffff50;
      ldexp__func_50(local_a0,(float16)auVar10,in_stack_ffffff58);
      param_3._8_4_ = local_70;
      param_3._12_4_ = local_6c;
      uVar18 = uVar19;
    }
    auVar6._4_4_ = in_stack_ffffff3c;
    auVar6._0_4_ = in_stack_ffffff38;
    auVar6._8_4_ = param_3._8_4_;
    auVar6._12_4_ = param_3._12_4_;
    __fixtfti((ulong128 *)&local_80,(float16)auVar6);
    uVar19 = uVar18 >> 5;
    if (uVar19 != 0) {
      iVar23 = uVar19 * 4;
      puVar26 = param_1;
      do {
        puVar26[0] = '\0';
        puVar26[1] = '\0';
        puVar26[2] = '\0';
        puVar26[3] = '\0';
        puVar26 = puVar26 + 4;
        iVar23 = iVar23 + -4;
      } while (iVar23 != 0);
    }
    bVar17 = (byte)uVar18;
    *(int *)(param_1 + uVar19 * 4) = ((int)local_74 >> 0x11) << (bVar17 & 0x1f);
    if (uVar27 != uVar19 + 1) {
      piVar21 = (int *)(param_1 + uVar19 * 4 + 4);
      iVar23 = uVar27 * 4 + uVar19 * -4 + -4;
      do {
        *piVar21 = (int)local_74 >> 0x11;
        piVar21 = piVar21 + 1;
        iVar23 = iVar23 + -4;
      } while (iVar23 != 0);
    }
    if (uVar22 == 0) {
      param_1 = (uchar *)0x1;
    }
    bVar15 = bVar17 & 7;
    uVar19 = local_7c << bVar15 | local_80 >> 0x20 - bVar15;
    uVar28 = (local_74 & 0x3ffff) << bVar15 | local_78 >> 0x20 - bVar15;
    uVar20 = (local_7c >> 1) >> (~bVar15 & 0x1f) | local_78 << bVar15;
    uVar27 = (local_74 & 0x3ffff) << bVar15;
    local_80 = local_80 << bVar15;
    local_a4 = uVar27 >> 0x10;
    uVar22 = uVar18 >> 3;
    if (bVar15 != 6) {
      if ((uVar18 & 7) == 7) {
        param_1[uVar22 + 0xf] = (byte)(local_74 >> 0x1f) | param_1[uVar22 + 0xf] & 0xfe;
      }
      else {
        local_a4._0_1_ = (byte)(uVar27 >> 0x10);
        local_a4 = (uint)(byte)(-2 << (bVar17 + 1 & 7) & param_1[uVar22 + 0xe] | (byte)local_a4);
      }
    }
    param_1[uVar22] = (byte)local_80 | param_1[uVar22] & ~(-1 << (bVar17 & 7));
    bVar17 = (byte)(uVar20 >> 0x18);
    auVar11._9_6_ = 0;
    auVar11._0_9_ = SUB159(ZEXT115(bVar17) << 0x38,6);
    auVar12._10_5_ = 0;
    auVar12._0_10_ = SUB1510(auVar11 << 0x30,5);
    auVar13._11_4_ = 0;
    auVar13._0_11_ = SUB1511(auVar12 << 0x28,4);
    auVar14._12_3_ = 0;
    auVar14._0_12_ = SUB1512(auVar13 << 0x20,3);
    auVar3[1] = (char)uVar20;
    auVar3[0] = (char)(uVar19 >> 0x18);
    auVar3._2_13_ = SUB1513(auVar14 << 0x18,2);
    *(ulonglong *)(param_1 + uVar22 + 1) =
         CONCAT44((uint)((ulonglong)(auVar3._0_8_ << 0x30) >> 0x20) | uVar19 >> 8 & 0xffff,
                  (uint)CONCAT11((char)uVar19,(char)(local_80 >> 0x18)) << 0x10 |
                  local_80 >> 8 & 0xffff);
    *(uint *)(param_1 + uVar22 + 9) =
         (uint)CONCAT11((char)uVar28,bVar17) << 0x10 | uVar20 >> 8 & 0xffff;
    param_1[uVar22 + 0xd] = (uchar)(uVar28 >> 8);
    param_1[uVar22 + 0xe] = (uchar)local_a4;
    param_3._8_4_ = local_a4;
  }
  return (char)param_3._8_4_;
}

