
float2 __cdecl __trunch(float2 param_1)

{
  float2 fVar1;
  byte bVar2;
  uint uVar3;
  float fVar4;
  
  fVar4 = __extendhfsf2(param_1);
  uVar3 = (uint)fVar4 >> 0x17 & 0xff;
  if (uVar3 < 0x96) {
    bVar2 = 1;
    if (0x7e < uVar3) {
      bVar2 = (char)((uint)fVar4 >> 0x17) + 0x8a;
    }
    uVar3 = 0xffffffff >> (bVar2 & 0x1f);
    if ((uVar3 & (uint)fVar4) != 0) {
      fVar1 = __truncsfhf2((float)(~uVar3 & (uint)fVar4));
      fVar4 = (float)(uint)(ushort)fVar1;
    }
  }
  return SUB42(fVar4,0);
}

