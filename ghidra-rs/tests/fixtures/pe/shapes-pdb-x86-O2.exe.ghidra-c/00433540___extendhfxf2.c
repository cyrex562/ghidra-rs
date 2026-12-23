
float10 * __cdecl __extendhfxf2(float10 *__return_storage_ptr__,float2 param_1)

{
  short sVar1;
  ushort uVar2;
  uint uVar3;
  
  uVar3 = (uint)__return_storage_ptr__ & 0x7fff;
  if ((((0x77ff < (uVar3 - 0x400 & 0xffff)) && (uVar3 < 0x7c00)) &&
      (uVar2 = (ushort)uVar3, uVar2 != 0)) && (sVar1 = 0xf, uVar2 != 0)) {
    for (; uVar2 >> sVar1 == 0; sVar1 = sVar1 + -1) {
    }
  }
  return (float10 *)((uint)__return_storage_ptr__ & 0x8000);
}

