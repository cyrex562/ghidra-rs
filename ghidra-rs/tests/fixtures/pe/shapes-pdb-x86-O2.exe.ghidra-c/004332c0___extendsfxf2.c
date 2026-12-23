
float10 * __cdecl __extendsfxf2(float10 *__return_storage_ptr__,float param_1)

{
  uint in_ECX;
  int iVar1;
  uint uVar2;
  
  uVar2 = (uint)__return_storage_ptr__ & 0x7fffffff;
  if (uVar2 - 0x800000 < 0x7f000000) {
    uVar2 = (uVar2 >> 0x17) + 0x3f80;
  }
  else if (uVar2 < 0x7f800000) {
    if (uVar2 == 0) {
      uVar2 = 0;
    }
    else {
      in_ECX = 0x1f;
      if (uVar2 != 0) {
        for (; uVar2 >> in_ECX == 0; in_ECX = in_ECX - 1) {
        }
      }
      uVar2 = 0x3f81 - ((in_ECX ^ 0x1f) + 0x38 & 0x3f) | uVar2 >> ((byte)in_ECX & 0x1f) ^ 1;
    }
  }
  else {
    uVar2 = CONCAT22((short)(uVar2 - 0x800000 >> 0x10),0x7fff);
  }
  iVar1 = movmskps(in_ECX,ZEXT416(__return_storage_ptr__));
  return (float10 *)(uVar2 | iVar1 << 0xf);
}

