
float16 * __cdecl __extendsftf2(float16 *__return_storage_ptr__,float param_1)

{
  uint uVar1;
  uint uVar2;
  float16 *pfVar3;
  uint in_EDX;
  undefined1 in_XMM0 [16];
  
  uVar2 = in_XMM0._0_4_ & 0x7fffffff;
  if (uVar2 - 0x800000 < 0x7f000000) {
    pfVar3 = (float16 *)0x0;
  }
  else if (uVar2 < 0x7f800000) {
    if (uVar2 == 0) {
      pfVar3 = (float16 *)0x0;
    }
    else {
      uVar1 = 0x1f;
      if (uVar2 != 0) {
        for (; uVar2 >> uVar1 == 0; uVar1 = uVar1 - 1) {
        }
      }
      in_EDX = (uVar1 ^ 0x1f) + 0x38 & 0x3f;
      pfVar3 = (float16 *)((ulonglong)uVar2 << ((byte)(in_EDX + 0x59) & 0x3f));
      if ((in_EDX + 0x59 & 0x40) != 0) {
        pfVar3 = (float16 *)0x0;
      }
    }
  }
  else {
    pfVar3 = (float16 *)0x0;
  }
  movmskps(in_EDX,in_XMM0);
  return pfVar3;
}

