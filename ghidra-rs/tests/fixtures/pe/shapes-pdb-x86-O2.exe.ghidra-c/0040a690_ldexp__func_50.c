
float16 * __cdecl ldexp__func_50(float16 *__return_storage_ptr__,float16 param_1,int param_2)

{
  float16 *pfVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  byte bVar4;
  int iVar5;
  uint uVar6;
  char cVar7;
  byte bVar8;
  ushort uVar9;
  char cVar10;
  float16 *in_ECX;
  uint in_EDX;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  int iVar16;
  uint uVar17;
  uint in_stack_00000008;
  uint local_98;
  uint local_90;
  uint local_70;
  float16 *local_6c;
  uint local_68 [7];
  float16 *local_4c;
  uint local_48 [3];
  float16 *local_3c;
  uint local_38 [10];
  
  local_90 = in_stack_00000008;
  auVar2._4_4_ = __return_storage_ptr__;
  auVar2._0_4_ = in_EDX;
  auVar2._8_4_ = in_stack_00000008;
  auVar2._12_4_ = param_1._0_4_;
  auVar3._4_4_ = __return_storage_ptr__;
  auVar3._0_4_ = in_EDX;
  auVar3._8_4_ = in_stack_00000008;
  auVar3._12_4_ = param_1._0_4_;
  iVar5 = __unordtf2((float16)auVar2,(float16)auVar3);
  uVar15 = param_1._0_4_;
  local_98 = in_EDX;
  if ((iVar5 == 0) && ((param_1._0_4_ & 0x7fffffff) < 0x7fff0000)) {
    uVar12 = param_1._0_4_ >> 0x10 & 0x7fff;
    if (uVar12 == 0) {
      uVar11 = param_1._0_4_ << 1 | in_stack_00000008 >> 0x1f;
      uVar12 = (int)__return_storage_ptr__ << 1 | in_EDX >> 0x1f;
      uVar15 = 0x1f;
      if (uVar11 != 0) {
        for (; uVar11 >> uVar15 == 0; uVar15 = uVar15 - 1) {
        }
      }
      uVar13 = in_stack_00000008 << 1 | (uint)__return_storage_ptr__ >> 0x1f;
      uVar6 = 0x1f;
      if (uVar13 != 0) {
        for (; uVar13 >> uVar6 == 0; uVar6 = uVar6 - 1) {
        }
      }
      uVar6 = uVar6 ^ 0x1f | 0x20;
      if (uVar11 != 0) {
        uVar6 = uVar15 ^ 0x1f;
      }
      uVar14 = in_EDX * 2;
      uVar15 = 0x1f;
      if (uVar14 != 0) {
        for (; uVar14 >> uVar15 == 0; uVar15 = uVar15 - 1) {
        }
      }
      uVar17 = 0x3f;
      if (uVar14 != 0) {
        uVar17 = uVar15;
      }
      uVar15 = 0x1f;
      if (uVar12 != 0) {
        for (; uVar12 >> uVar15 == 0; uVar15 = uVar15 - 1) {
        }
      }
      uVar15 = uVar15 ^ 0x1f;
      if (uVar12 == 0) {
        uVar15 = (uVar17 ^ 0x1f) + 0x20;
      }
      uVar12 = uVar15 + 0x40;
      if (uVar11 != 0 || uVar13 != 0) {
        uVar12 = uVar6;
      }
      uVar12 = 0xf - uVar12;
    }
    if ((int)param_1._4_4_ < 0) {
      uVar15 = param_1._0_4_ & 0x80000000;
      if ((int)-uVar12 < (int)param_1._4_4_) {
        uVar15 = param_1._0_4_ + param_1._4_4_ * 0x10000;
      }
      else {
        if ((int)(-0x70 - uVar12) <= (int)param_1._4_4_) {
          iVar5 = 1 - (param_1._4_4_ + uVar12);
          if ((int)-param_1._4_4_ < iVar5) {
            iVar5 = -param_1._4_4_;
          }
          cVar10 = '\0';
          for (pfVar1 = __return_storage_ptr__; ((uint)pfVar1 & 1) == 0;
              pfVar1 = (float16 *)((uint)pfVar1 >> 1 | 0x80000000)) {
            cVar10 = cVar10 + '\x01';
          }
          bVar8 = 0;
          for (uVar11 = in_EDX; (uVar11 & 1) == 0; uVar11 = uVar11 >> 1 | 0x80000000) {
            bVar8 = bVar8 + 1;
          }
          bVar4 = cVar10 + 0x20;
          if (in_EDX != 0) {
            bVar4 = bVar8;
          }
          iVar16 = 0;
          if (param_1._0_4_ != 0) {
            for (; (param_1._0_4_ >> iVar16 & 1) == 0; iVar16 = iVar16 + 1) {
            }
          }
          cVar10 = ' ';
          if (param_1._0_4_ != 0) {
            cVar10 = (char)iVar16;
          }
          iVar16 = 0;
          if (in_stack_00000008 != 0) {
            for (; (in_stack_00000008 >> iVar16 & 1) == 0; iVar16 = iVar16 + 1) {
            }
          }
          cVar7 = (char)iVar16;
          if (in_stack_00000008 == 0) {
            cVar7 = cVar10 + ' ';
          }
          bVar8 = cVar7 + 0x40;
          if (in_EDX != 0 || __return_storage_ptr__ != (float16 *)0x0) {
            bVar8 = bVar4;
          }
          bVar4 = (char)iVar5 - 1;
          local_38[2] = 0;
          local_38[3] = 0;
          local_38[4] = 0;
          local_38[5] = 0;
          local_38[1] = (uint)(0 < (int)uVar12) << 0x10 | param_1._0_4_ & 0xffff;
          local_3c = __return_storage_ptr__;
          local_38[0] = in_stack_00000008;
          uVar6 = (uint)(bVar4 >> 3 & 0xc);
          uVar12 = *(uint *)((int)local_38 + uVar6 + 4);
          uVar17 = *(uint *)((int)local_38 + uVar6) >> (bVar4 & 0x1f) |
                   uVar12 << 0x20 - (bVar4 & 0x1f);
          uVar11 = *(uint *)((int)local_48 + uVar6 + 0xc);
          uVar13 = uVar11 >> (bVar4 & 0x1f) |
                   *(uint *)((int)local_38 + uVar6) << 0x20 - (bVar4 & 0x1f);
          uVar6 = *(uint *)((int)local_48 + uVar6 + 8) >> (bVar4 & 0x1f) |
                  uVar11 << 0x20 - (bVar4 & 0x1f);
          uVar11 = (uint)(0xfffffffe < uVar6);
          uVar14 = uVar13 + uVar11;
          uVar11 = (uint)CARRY4(uVar13,uVar11);
          uVar13 = uVar17 + uVar11;
          uVar12 = (uVar12 >> (bVar4 & 0x1f)) + (uint)CARRY4(uVar17,uVar11);
          *(uint *)((int)in_ECX + 4) = uVar13 * -0x80000000 | uVar14 >> 1;
          *(uint *)((int)in_ECX + 8) = uVar12 * -0x80000000 | uVar13 >> 1;
          *(uint *)((int)in_ECX + 0xc) = (uVar12 >> 1) + uVar15;
          *(uint *)in_ECX =
               ~(uint)(bVar8 == (bVar4 & 0x7f)) & (uVar14 * -0x80000000 | uVar6 + 1 >> 1);
          return in_ECX;
        }
        local_98 = 0;
        __return_storage_ptr__ = (float16 *)0x0;
        local_90 = 0;
      }
    }
    else {
      if ((int)(0x7ffe - uVar12) < (int)param_1._4_4_) {
        *(uint *)((int)in_ECX + 0xc) = param_1._0_4_ & 0x80000000 | 0x7fff0000;
        *(undefined4 *)((int)in_ECX + 8) = 0;
        *(undefined4 *)((int)in_ECX + 4) = 0;
        *(undefined4 *)in_ECX = 0;
        return in_ECX;
      }
      iVar5 = uVar12 + param_1._4_4_;
      if (iVar5 == 0 || SCARRY4(uVar12,param_1._4_4_) != iVar5 < 0) {
        local_6c = __return_storage_ptr__;
        local_68[0] = in_stack_00000008;
        local_68[1] = param_1._0_4_;
        bVar8 = SUB161((undefined1  [16])param_1 >> 0x20,0);
        iVar5 = (int)(char)-(bVar8 >> 3 & 0xc);
        uVar12 = *(uint *)((int)local_68 + iVar5 + -4);
        local_90 = *(uint *)((int)local_68 + iVar5) << (bVar8 & 0x1f) |
                   uVar12 >> 0x20 - (bVar8 & 0x1f);
        local_98 = *(uint *)((int)local_68 + iVar5 + -8);
        uVar15 = *(int *)((int)local_68 + iVar5 + 4) << (bVar8 & 0x1f) |
                 *(uint *)((int)local_68 + iVar5) >> 0x20 - (bVar8 & 0x1f);
        __return_storage_ptr__ =
             (float16 *)(uVar12 << (bVar8 & 0x1f) | local_98 >> 0x20 - (bVar8 & 0x1f));
      }
      else {
        if (0 < (int)uVar12) {
          uVar15 = param_1._0_4_ + param_1._4_4_ * 0x10000;
          goto LAB_0040aa27;
        }
        local_68[2] = 0;
        local_68[3] = 0;
        local_68[4] = 0;
        local_68[5] = 0;
        local_4c = __return_storage_ptr__;
        local_48[0] = in_stack_00000008;
        local_48[1] = param_1._0_4_;
        bVar8 = 1 - (char)uVar12;
        uVar9 = CONCAT11(bVar8 >> 3,bVar8) & 0xcff;
        bVar8 = (byte)uVar9;
        cVar10 = -(char)(uVar9 >> 8);
        param_1._4_4_ = (uint)CONCAT11(cVar10,bVar8);
        iVar16 = (int)cVar10;
        uVar12 = *(uint *)((int)local_68 + iVar16 + 0x1c);
        local_90 = *(uint *)((int)local_48 + iVar16) << (bVar8 & 0x1f) |
                   uVar12 >> 0x20 - (bVar8 & 0x1f);
        uVar15 = (*(int *)((int)local_48 + iVar16 + 4) << (bVar8 & 0x1f) |
                 *(uint *)((int)local_48 + iVar16) >> 0x20 - (bVar8 & 0x1f)) & 0xffff |
                 iVar5 * 0x10000;
        local_98 = *(uint *)((int)local_68 + iVar16 + 0x18);
        __return_storage_ptr__ =
             (float16 *)(uVar12 << (bVar8 & 0x1f) | local_98 >> 0x20 - (bVar8 & 0x1f));
      }
      uVar15 = uVar15 | param_1._0_4_ & 0x80000000;
      local_98 = local_98 << ((byte)param_1._4_4_ & 0x1f);
    }
  }
LAB_0040aa27:
  *(uint *)in_ECX = local_98;
  *(float16 **)((int)in_ECX + 4) = __return_storage_ptr__;
  *(uint *)((int)in_ECX + 8) = local_90;
  *(uint *)((int)in_ECX + 0xc) = uVar15;
  return in_ECX;
}

