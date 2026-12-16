
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

c_int rand(void)

{
  ulonglong uVar1;
  int iVar2;
  uint uVar3;
  ulonglong uVar4;
  
                    /* Unresolved local var: u64 z@[???] */
  uVar4 = (ulonglong)rand_state.s._4_4_ + 0x7f4a7c15;
  rand_state.s._0_4_ =
       rand_state.s._0_4_ + -0x61c88647 + (uint)(0xffffffff80b583ea < (ulonglong)rand_state.s._4_4_)
  ;
  uVar1 = (((ulonglong)rand_state.s._0_4_ & 0x3fffffff) << 2 | (uVar4 & 0xffffffff) >> 0x1e) ^ uVar4
  ;
  rand_state.s._4_4_ = (int)uVar4;
  iVar2 = (int)uVar1;
  uVar1 = ((uVar1 & 0xffffffff) * 0x1ce4e5b9 >> 0x20) + (longlong)iVar2 * -0x40a7b893 +
          (longlong)(int)(rand_state.s._0_4_ >> 0x1e ^ rand_state.s._0_4_) * 0x1ce4e5b9;
  uVar3 = iVar2 * 0x1ce4e5b9;
  uVar3 = ((uint)((uVar1 & 0xffffffff) << 5) | uVar3 >> 0x1b) ^ uVar3;
  return (c_int)((((ulonglong)uVar3 * 0x133111eb >> 0x20) + (longlong)(int)uVar3 * -0x6b2fb645 +
                  (longlong)(int)((uint)((uVar1 & 0xffffffff) >> 0x1b) ^ (uint)uVar1) * 0x133111eb &
                 0xffffffff) >> 1);
}

