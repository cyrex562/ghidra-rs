
undefined1 __cdecl __fixunstfei(uchar *param_1,uint param_2,float16 param_3)

{
  uchar *puVar1;
  short sVar2;
  undefined1 auVar3 [15];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined8 uVar8;
  undefined1 auVar9 [16];
  undefined1 auVar10 [15];
  undefined1 auVar11 [15];
  undefined1 auVar12 [15];
  undefined1 auVar13 [15];
  ushort uVar14;
  byte bVar16;
  uint uVar15;
  uint uVar17;
  uint uVar18;
  byte bVar19;
  uint uVar20;
  ulong64 uVar21;
  undefined4 in_stack_0000001c;
  uint in_stack_00000020;
  undefined4 in_stack_ffffff78;
  undefined4 in_stack_ffffff7c;
  uint local_6c;
  uint local_68;
  uint local_50;
  uint local_4c;
  uint local_48;
  int local_44;
  undefined4 local_40;
  undefined4 local_3c;
  undefined4 local_38;
  uint local_34;
  undefined4 local_30;
  undefined4 local_2c;
  uint local_28;
  
  if (param_2 == 0) {
    uVar20 = 1;
  }
  else {
    uVar14 = (short)((param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar14 != 0) {
      for (; uVar14 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    bVar16 = 0x1f;
    if (uVar14 != 0) {
      bVar16 = (byte)sVar2;
    }
    uVar17 = 1 << (0x10 - (bVar16 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar20 = 8;
    if (uVar17 < 8) {
      uVar20 = uVar17;
    }
  }
  uVar20 = -uVar20 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0)
                              ) - 1) + uVar20 & 0xffff;
  uVar8 = SUB168((undefined1  [16])param_3 >> 0x40,0);
  switch(uVar20 >> 2) {
  case 0:
    break;
  case 1:
    auVar7._8_4_ = in_stack_0000001c;
    auVar7._0_8_ = uVar8;
    auVar7._12_4_ = in_stack_00000020;
    in_stack_00000020 = __fixunstfsi((float16)auVar7);
    *(uint *)param_1 = in_stack_00000020;
    break;
  case 2:
    auVar9._8_4_ = in_stack_0000001c;
    auVar9._0_8_ = uVar8;
    auVar9._12_4_ = in_stack_00000020;
    uVar21 = __fixunstfdi((float16)auVar9);
    in_stack_00000020 = (uint)uVar21;
    *(ulong64 *)param_1 = uVar21;
    break;
  case 3:
    auVar5._4_4_ = in_stack_ffffff7c;
    auVar5._0_4_ = in_stack_ffffff78;
    auVar5._8_4_ = param_3._8_4_;
    auVar5._12_4_ = param_3._12_4_;
    __fixunstfti((ulong128 *)&local_30,(float16)auVar5);
    *(undefined4 *)param_1 = local_30;
    *(undefined4 *)(param_1 + 4) = local_2c;
    *(uint *)(param_1 + 8) = local_28;
    in_stack_00000020 = local_28;
    break;
  case 4:
    auVar4._4_4_ = in_stack_ffffff7c;
    auVar4._0_4_ = in_stack_ffffff78;
    auVar4._8_4_ = param_3._8_4_;
    auVar4._12_4_ = param_3._12_4_;
    __fixunstfti((ulong128 *)&local_40,(float16)auVar4);
    *(undefined4 *)param_1 = local_40;
    *(undefined4 *)(param_1 + 4) = local_3c;
    *(undefined4 *)(param_1 + 8) = local_38;
    *(uint *)(param_1 + 0xc) = local_34;
    in_stack_00000020 = local_34;
    break;
  default:
    local_68 = 0;
    if (((in_stack_00000020 >> 0x10) - 1 & 0x7fff) < 0x7ffe) {
      uVar18 = in_stack_00000020 >> 0x10 & 0x7fff;
      uVar17 = 0x406f;
      if (0x406f < uVar18) {
        uVar17 = uVar18;
      }
      local_68 = uVar17 + 0x7fffbf91 & 0x7fffffff;
    }
    auVar6._4_4_ = in_stack_ffffff7c;
    auVar6._0_4_ = in_stack_ffffff78;
    auVar6._8_4_ = param_3._8_4_;
    auVar6._12_4_ = param_3._12_4_;
    __fixunstfti((ulong128 *)&local_50,(float16)auVar6);
    if (uVar20 == 0) {
      param_1 = (uchar *)0x1;
    }
    else {
      uVar17 = 0;
      do {
        puVar1 = param_1 + uVar17;
        puVar1[0] = '\0';
        puVar1[1] = '\0';
        puVar1[2] = '\0';
        puVar1[3] = '\0';
        uVar17 = uVar17 + 4;
      } while (uVar20 != uVar17);
    }
    bVar16 = (byte)local_68 & 7;
    uVar20 = local_44 << bVar16 | local_48 >> 0x20 - bVar16;
    uVar17 = local_4c << bVar16 | local_50 >> 0x20 - bVar16;
    local_50 = local_50 << bVar16;
    uVar18 = (local_4c >> 1) >> (~bVar16 & 0x1f) | local_48 << bVar16;
    local_6c = (uint)(local_44 << bVar16) >> 0x10;
    uVar15 = local_68 >> 3;
    bVar19 = (byte)local_68 & 7;
    if ((~local_68 & 7) != 0) {
      local_6c = (uint)(byte)(-2 << bVar19 & param_1[uVar15 + 0xe] |
                             (byte)((uint)(local_44 << bVar16) >> 0x10));
    }
    param_1[uVar15] = (byte)local_50 | param_1[uVar15] & ~(-1 << bVar19);
    bVar16 = (byte)(uVar18 >> 0x18);
    auVar10._9_6_ = 0;
    auVar10._0_9_ = SUB159(ZEXT115(bVar16) << 0x38,6);
    auVar11._10_5_ = 0;
    auVar11._0_10_ = SUB1510(auVar10 << 0x30,5);
    auVar12._11_4_ = 0;
    auVar12._0_11_ = SUB1511(auVar11 << 0x28,4);
    auVar13._12_3_ = 0;
    auVar13._0_12_ = SUB1512(auVar12 << 0x20,3);
    auVar3[1] = (char)uVar18;
    auVar3[0] = (char)(uVar17 >> 0x18);
    auVar3._2_13_ = SUB1513(auVar13 << 0x18,2);
    *(ulonglong *)(param_1 + uVar15 + 1) =
         CONCAT44((uint)((ulonglong)(auVar3._0_8_ << 0x30) >> 0x20) | uVar17 >> 8 & 0xffff,
                  (uint)CONCAT11((char)uVar17,(char)(local_50 >> 0x18)) << 0x10 |
                  local_50 >> 8 & 0xffff);
    *(uint *)(param_1 + uVar15 + 9) =
         (uint)CONCAT11((char)uVar20,bVar16) << 0x10 | uVar18 >> 8 & 0xffff;
    param_1[uVar15 + 0xd] = (uchar)(uVar20 >> 8);
    param_1[uVar15 + 0xe] = (uchar)local_6c;
    in_stack_00000020 = local_6c;
  }
  return (char)in_stack_00000020;
}

