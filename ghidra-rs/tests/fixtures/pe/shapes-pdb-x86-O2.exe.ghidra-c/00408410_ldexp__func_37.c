
float10 * __cdecl ldexp__func_37(float10 *__return_storage_ptr__,float10 param_1,int param_2)

{
  float10 *pfVar1;
  byte bVar2;
  float10 *in_EAX;
  uint uVar3;
  int in_ECX;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  float10 *in_stack_00000008;
  float10 *local_a0;
  uint local_9c [11];
  float10 *local_70;
  uint local_68;
  undefined4 local_40;
  undefined4 uStack_3c;
  undefined4 uStack_38;
  undefined4 uStack_34;
  float10 *local_30 [8];
  
  if (!NAN((float10)CONCAT28(param_1._0_2_,CONCAT44(in_stack_00000008,__return_storage_ptr__)))) {
    local_68 = (uint)param_1._0_2_;
    uVar5 = (param_1._0_2_ & 0x7fff) - 0x7fff;
    in_EAX = (float10 *)(uVar5 - (in_stack_00000008 < (float10 *)0x80000000));
    if ((param_1._0_2_ & 0x7fff) < 0x7fff || uVar5 < (in_stack_00000008 < (float10 *)0x80000000)) {
      uVar3 = (local_68 & 0x7fff) << 1 | (uint)in_stack_00000008 >> 0x1f;
      uVar5 = local_68 & 0x7fff;
      if ((param_1._0_2_ & 0x7fff) == 0) {
        uVar7 = (int)__return_storage_ptr__ * 2;
        uVar6 = (int)in_stack_00000008 << 1 | (uint)__return_storage_ptr__ >> 0x1f;
        uVar5 = 0x1f;
        if (uVar7 != 0) {
          for (; uVar7 >> uVar5 == 0; uVar5 = uVar5 - 1) {
          }
        }
        uVar4 = 0x3f;
        if (uVar7 != 0) {
          uVar4 = uVar5;
        }
        uVar5 = 0x1f;
        if (uVar6 != 0) {
          for (; uVar6 >> uVar5 == 0; uVar5 = uVar5 - 1) {
          }
        }
        uVar7 = uVar5 ^ 0x1f;
        if (uVar6 == 0) {
          uVar7 = (uVar4 ^ 0x1f) + 0x20;
        }
        uVar5 = 0x1f;
        if (uVar3 != 0) {
          for (; uVar3 >> uVar5 == 0; uVar5 = uVar5 - 1) {
          }
        }
        uVar5 = uVar5 ^ 0x1f | 0x20;
        if (uVar3 == 0) {
          uVar5 = uVar7 + 0x40;
        }
        uVar5 = 0x40 - uVar5;
      }
      if (in_ECX < 0) {
        in_EAX = (float10 *)(local_68 & 0x8000);
        if ((int)-uVar5 < in_ECX) {
          in_EAX = in_stack_00000008;
        }
        else if ((int)(-0x40 - uVar5) <= in_ECX) {
          uVar5 = 1 - (in_ECX + uVar5);
          if (-in_ECX < (int)uVar5) {
            uVar5 = -in_ECX;
          }
          for (; ((uint)in_stack_00000008 & 1) == 0;
              in_stack_00000008 = (float10 *)((uint)in_stack_00000008 >> 1 | 0x80000000)) {
          }
          for (pfVar1 = __return_storage_ptr__; ((uint)pfVar1 & 1) == 0;
              pfVar1 = (float10 *)((uint)pfVar1 >> 1 | 0x80000000)) {
          }
          for (uVar3 = uVar5; (uVar3 & 1) == 0; uVar3 = uVar3 >> 1 | 0x80000000) {
          }
          for (local_68 = local_68 | 0x10000; (local_68 & 1) == 0;
              local_68 = local_68 >> 1 | 0x80000000) {
          }
          bVar2 = (char)uVar5 - 1;
          local_a0 = __return_storage_ptr__;
          local_9c[3] = 0;
          local_9c[4] = 0;
          local_9c[5] = 0;
          local_9c[6] = 0;
          local_9c[2] = 0;
          local_9c[1] = 0;
          uVar3 = (uint)(bVar2 >> 3 & 0xc);
          uVar5 = *(uint *)((int)local_9c + uVar3 + 4);
          in_EAX = (float10 *)
                   (((uVar5 >> (bVar2 & 0x1f) |
                     *(int *)((int)local_9c + uVar3 + 8) << 0x20 - (bVar2 & 0x1f)) +
                     (uint)CARRY4(*(uint *)((int)local_9c + uVar3) >> (bVar2 & 0x1f) |
                                  uVar5 << 0x20 - (bVar2 & 0x1f),
                                  (uint)(0xfffffffe <
                                        (*(uint *)((int)local_9c + (uVar3 - 4)) >> (bVar2 & 0x1f) |
                                        *(uint *)((int)local_9c + uVar3) << 0x20 - (bVar2 & 0x1f))))
                    & 0xffff) >> 1);
        }
      }
      else {
        in_EAX = (float10 *)(local_68 & 0x8000);
        if (in_ECX <= (int)(0x7ffe - uVar5)) {
          if (uVar5 + in_ECX == 0 || SCARRY4(uVar5,in_ECX) != (int)(uVar5 + in_ECX) < 0) {
            local_9c[7] = 0;
            local_9c[8] = 0;
            local_9c[9] = 0;
            local_9c[10] = 0;
            local_70 = __return_storage_ptr__;
          }
          else if ((int)uVar5 < 1) {
            local_40 = 0;
            uStack_3c = 0;
            uStack_38 = 0;
            uStack_34 = 0;
            local_30[0] = __return_storage_ptr__;
            in_EAX = *(float10 **)
                      ((int)local_30 + (int)(char)-((byte)(1U - (char)uVar5) >> 3 & 0xc));
          }
          else {
            in_EAX = in_stack_00000008;
          }
        }
      }
    }
  }
  return in_EAX;
}

