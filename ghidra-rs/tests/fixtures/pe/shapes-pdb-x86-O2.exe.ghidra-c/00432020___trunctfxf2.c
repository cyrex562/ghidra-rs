
float10 * __cdecl __trunctfxf2(float10 *__return_storage_ptr__,float16 param_1)

{
  float10 *pfVar1;
  uint uVar2;
  uint uVar3;
  short sVar4;
  bool bVar5;
  uint in_stack_00000008;
  
  uVar2 = param_1._0_4_ << 0xf | in_stack_00000008 >> 0x11;
  pfVar1 = (float10 *)(param_1._4_4_ & 0x7fffffff);
  if ((float10 *)0x7fff0000 < pfVar1 ||
      0x7fff0000U - (int)pfVar1 <
      (uint)(param_1._0_4_ != 0 ||
            -param_1._0_4_ <
            (uint)(in_stack_00000008 != 0 ||
                  -in_stack_00000008 < (uint)(__return_storage_ptr__ != (float10 *)0x0)))) {
    return pfVar1;
  }
  sVar4 = (short)((uint)pfVar1 >> 0x10);
  uVar3 = in_stack_00000008 & 0x1ffff;
  if (uVar3 < 0x10001 && (uint)(__return_storage_ptr__ != (float10 *)0x0) <= 0x10000 - uVar3) {
    if (__return_storage_ptr__ != (float10 *)0x0 || uVar3 != 0x10000) goto joined_r0x00432101;
    bVar5 = CARRY4(uVar2,in_stack_00000008 >> 0x11 & 1);
  }
  else {
    bVar5 = 0xfffffffe < uVar2;
  }
  sVar4 = sVar4 + (ushort)CARRY4(param_1._4_4_ << 0xf | param_1._0_4_ >> 0x11 | 0x80000000,
                                 (uint)bVar5);
joined_r0x00432101:
  pfVar1 = (float10 *)0x80000000;
  if (sVar4 == 0) {
    pfVar1 = (float10 *)0x7fffffff;
  }
  return pfVar1;
}

