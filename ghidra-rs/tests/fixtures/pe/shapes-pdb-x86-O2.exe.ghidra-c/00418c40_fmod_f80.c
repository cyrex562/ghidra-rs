
float10 * __cdecl fmod_f80(float10 *__return_storage_ptr__,float10 param_1,float10 param_2)

{
  int iVar1;
  float10 fVar2;
  float10 *in_EAX;
  uint uVar3;
  int iVar4;
  float10 *pfVar5;
  byte bVar6;
  byte bVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  bool bVar12;
  uint in_stack_00000008;
  uint in_stack_00000016;
  uint local_104;
  uint local_fc;
  uint local_f8;
  float10 *local_b0;
  uint uStack_ac;
  ushort uStack_88;
  float10 *local_50;
  uint local_4c [7];
  float10 *local_30;
  int local_2c [7];
  
  fVar2 = (float10)CONCAT46(in_stack_00000016,param_1._4_6_);
  if ((fVar2 != (float10)0) || (NAN(fVar2) || NAN((float10)0))) {
    uVar9 = param_1._0_2_ & 0x7fff;
    in_EAX = (float10 *)CONCAT31((int3)((uint)in_EAX >> 8),NAN(fVar2));
    if (uVar9 != 0x7fff && !NAN(fVar2)) {
      uStack_88 = (ushort)(in_stack_00000016 >> 0x10);
      local_b0 = (float10 *)((unkuint10)param_1 >> 0x20);
      local_2c[1] = param_1._0_2_ & 0x7fff;
      local_4c[1] = uStack_88 & 0x7fff;
      uStack_ac = (uint)((unkuint10)fVar2 >> 0x20);
      if (local_4c[1] < (uint)local_2c[1] ||
          local_4c[1] - local_2c[1] <
          (uint)(uStack_ac < in_stack_00000008 ||
                uStack_ac - in_stack_00000008 < (uint)(local_b0 < __return_storage_ptr__))) {
        local_f8 = uStack_ac;
        uVar3 = uStack_88 & 0x7fff;
        if ((param_1._0_2_ & 0x7fff) == 0) {
          uVar9 = local_2c[1] << 0x10 | in_stack_00000008 >> 0x10;
          uVar11 = in_stack_00000008 << 0x10 | (uint)__return_storage_ptr__ >> 0x10;
          iVar4 = 0x1f;
          if (uVar9 != 0) {
            for (; uVar9 >> iVar4 == 0; iVar4 = iVar4 + -1) {
            }
          }
          iVar1 = 0x1f;
          if (uVar11 != 0) {
            for (; uVar11 >> iVar1 == 0; iVar1 = iVar1 + -1) {
            }
          }
          bVar6 = (byte)iVar1 ^ 0x1f | 0x20;
          if (uVar9 != 0) {
            bVar6 = (byte)iVar4 ^ 0x1f;
          }
          uVar8 = (int)__return_storage_ptr__ << 0x10;
          iVar4 = 0x1f;
          if (uVar8 != 0) {
            for (; uVar8 >> iVar4 == 0; iVar4 = iVar4 + -1) {
            }
          }
          local_30 = __return_storage_ptr__;
          bVar7 = 0x40;
          if (uVar8 != 0) {
            bVar7 = (byte)iVar4 ^ 0x1f;
          }
          bVar7 = bVar7 + 0x40;
          if (uVar11 != 0 || uVar9 != 0) {
            bVar7 = bVar6;
          }
          local_4c[3] = 0;
          local_4c[4] = 0;
          local_4c[5] = 0;
          local_4c[6] = 0;
          bVar7 = bVar7 + 0x70;
          uVar9 = 1 - (bVar7 & 0x7f);
          iVar4 = (int)(char)-(bVar7 >> 3 & 0xc);
          uVar11 = *(uint *)((int)local_4c + iVar4 + 0x1c);
          in_stack_00000008 =
               *(int *)((int)local_2c + iVar4) << (bVar7 & 0x1f) | uVar11 >> 0x20 - (bVar7 & 0x1f);
          __return_storage_ptr__ = (float10 *)(uVar11 << (bVar7 & 0x1f));
        }
        if ((in_stack_00000016 & 0x7fff0000) == 0) {
          iVar4 = 0x1f;
          if (local_b0 != (float10 *)0x0) {
            for (; (uint)local_b0 >> iVar4 == 0; iVar4 = iVar4 + -1) {
            }
          }
          bVar6 = 0x3f;
          if (local_b0 != (float10 *)0x0) {
            bVar6 = (byte)iVar4;
          }
          iVar4 = 0x1f;
          if (uStack_ac != 0) {
            for (; uStack_ac >> iVar4 == 0; iVar4 = iVar4 + -1) {
            }
          }
          bVar7 = (byte)iVar4 ^ 0x1f;
          if (uStack_ac == 0) {
            bVar7 = (bVar6 ^ 0x1f) + 0x20;
          }
          iVar4 = 0x1f;
          if ((in_stack_00000016 & 0x7fff0000) != 0) {
            for (; local_4c[1] >> iVar4 == 0; iVar4 = iVar4 + -1) {
            }
          }
          bVar6 = (byte)iVar4 ^ 0x1f | 0x20;
          if ((in_stack_00000016 & 0x7fff0000) == 0) {
            bVar6 = bVar7 + 0x40;
          }
          bVar6 = bVar6 + 0x40;
          local_50 = local_b0;
          local_4c[0] = uStack_ac;
          iVar4 = (int)(char)-(bVar6 >> 3 & 0xc);
          uVar3 = *(uint *)((int)local_4c + iVar4 + -4);
          local_f8 = *(int *)((int)local_4c + iVar4) << (bVar6 & 0x1f) |
                     uVar3 >> 0x20 - (bVar6 & 0x1f);
          local_b0 = (float10 *)(uVar3 << (bVar6 & 0x1f));
          uVar3 = 1 - (bVar6 & 0x7f);
        }
        local_fc = 0;
        if ((int)uVar3 < (int)uVar9) {
          local_fc = 0;
          local_104 = 0;
          do {
            pfVar5 = (float10 *)((int)__return_storage_ptr__ - (int)local_b0);
            uVar10 = (in_stack_00000008 - local_f8) - (uint)(__return_storage_ptr__ < local_b0);
            uVar11 = (uint)(in_stack_00000008 < local_f8 ||
                           in_stack_00000008 - local_f8 < (uint)(__return_storage_ptr__ < local_b0))
            ;
            uVar8 = local_fc - uVar11;
            iVar4 = local_104 - (local_fc < uVar11);
            if (iVar4 < 0) {
              local_104 = local_104 << 1 | local_fc >> 0x1f;
              local_fc = local_fc << 1 | in_stack_00000008 >> 0x1f;
            }
            else {
              if ((iVar4 == 0 && uVar10 == 0) && (uVar8 == 0 && pfVar5 == (float10 *)0x0)) {
                return pfVar5;
              }
              local_104 = iVar4 * 2 | uVar8 >> 0x1f;
              local_fc = uVar8 * 2 | uVar10 >> 0x1f;
              __return_storage_ptr__ = pfVar5;
              in_stack_00000008 = uVar10;
            }
            in_stack_00000008 = in_stack_00000008 << 1 | (uint)__return_storage_ptr__ >> 0x1f;
            __return_storage_ptr__ = (float10 *)((int)__return_storage_ptr__ * 2);
            uVar9 = uVar9 - 1;
          } while ((int)uVar3 < (int)uVar9);
          uVar9 = uVar3;
        }
        else {
          local_104 = 0;
        }
        uVar3 = (uint)(in_stack_00000008 < local_f8 ||
                      in_stack_00000008 - local_f8 < (uint)(__return_storage_ptr__ < local_b0));
        uVar11 = (uint)(local_fc < uVar3);
        if (-1 < (int)(local_104 - uVar11)) {
          bVar12 = __return_storage_ptr__ < local_b0;
          __return_storage_ptr__ = (float10 *)((int)__return_storage_ptr__ - (int)local_b0);
          in_stack_00000008 = (in_stack_00000008 - local_f8) - (uint)bVar12;
          pfVar5 = (float10 *)(local_fc - uVar3 | (uint)__return_storage_ptr__);
          if ((local_104 == uVar11 && in_stack_00000008 == 0) && pfVar5 == (float10 *)0x0) {
            return pfVar5;
          }
        }
        for (; -1 < (int)in_stack_00000008; in_stack_00000008 = in_stack_00000008 << 1 | uVar3) {
          uVar3 = (uint)__return_storage_ptr__ >> 0x1f;
          __return_storage_ptr__ = (float10 *)((int)__return_storage_ptr__ * 2);
          uVar9 = uVar9 - 1;
        }
        in_EAX = (float10 *)(param_1._0_2_ & 0x8000);
        if ((-0x40 < (int)uVar9) && ((int)uVar9 < 1)) {
          in_EAX = (float10 *)0x0;
          bVar6 = 1 - (char)uVar9;
          if ((bVar6 & 0x20) == 0) {
            in_EAX = (float10 *)(in_stack_00000008 >> (bVar6 & 0x1f));
          }
        }
      }
      else {
        in_EAX = (float10 *)((uint)local_b0 ^ (uint)__return_storage_ptr__);
      }
    }
  }
  return in_EAX;
}

