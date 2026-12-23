
float10 * __cdecl __extenddfxf2(float10 *__return_storage_ptr__,double param_1)

{
  uint uVar1;
  byte bVar2;
  undefined1 auVar3 [16];
  uint uVar4;
  float10 *pfVar5;
  uint uVar6;
  uint unaff_ESI;
  uint in_stack_00000008;
  
  auVar3._4_4_ = in_stack_00000008;
  auVar3._0_4_ = __return_storage_ptr__;
  uVar4 = in_stack_00000008 & 0x7fffffff;
  if (uVar4 - 0x100000 >> 0x15 < 0x3ff) {
    pfVar5 = (float10 *)
             (in_stack_00000008 << 0xb | (uint)__return_storage_ptr__ >> 0x15 | 0x80000000);
  }
  else if (uVar4 >> 0x14 < 0x7ff) {
    if (__return_storage_ptr__ == (float10 *)0x0 && uVar4 == 0) {
      pfVar5 = (float10 *)0x0;
    }
    else {
      uVar6 = 0x1f;
      if (__return_storage_ptr__ != (float10 *)0x0) {
        for (; (uint)__return_storage_ptr__ >> uVar6 == 0; uVar6 = uVar6 - 1) {
        }
      }
      uVar1 = 0x1f;
      if (uVar4 != 0) {
        for (; uVar4 >> uVar1 == 0; uVar1 = uVar1 - 1) {
        }
      }
      uVar6 = uVar6 ^ 0x1f | 0x20;
      if (uVar4 != 0) {
        uVar6 = uVar1 ^ 0x1f;
      }
      bVar2 = (byte)uVar6 & 0x1f;
      unaff_ESI = (int)__return_storage_ptr__ << ((byte)uVar6 & 0x1f);
      uVar1 = unaff_ESI;
      if ((uVar6 & 0x20) == 0) {
        uVar1 = uVar4 << bVar2 | (uint)__return_storage_ptr__ >> 0x20 - bVar2;
      }
      pfVar5 = (float10 *)(uVar1 | 0x80000000);
    }
  }
  else {
    pfVar5 = (float10 *)
             (in_stack_00000008 << 0xb | (uint)__return_storage_ptr__ >> 0x15 | 0x80000000);
  }
  auVar3._8_8_ = 0;
  movmskpd(unaff_ESI,auVar3);
  return pfVar5;
}

