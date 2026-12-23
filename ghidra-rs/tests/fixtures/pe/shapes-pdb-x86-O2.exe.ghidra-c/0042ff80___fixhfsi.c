
int __cdecl __fixhfsi(float2 param_1)

{
  int iVar1;
  uint uVar2;
  byte bVar3;
  ushort uVar4;
  uint uVar5;
  
  iVar1 = 0;
  uVar4 = (ushort)param_1 >> 10 & 0x1f;
  if (0xe < uVar4) {
    if (uVar4 != 0x1f) {
      uVar5 = (ushort)param_1 & 0x3ff | 0x400;
      bVar3 = (byte)((ushort)param_1 >> 10);
      if (uVar4 < 0x19) {
        uVar5 = uVar5 >> (9 - bVar3 & 0xf);
      }
      else {
        uVar5 = uVar5 << (bVar3 + 7 & 0x1f);
      }
      uVar2 = -uVar5;
      if (-1 < (short)param_1) {
        uVar2 = uVar5;
      }
      return uVar2;
    }
    iVar1 = ((short)param_1 < 0) + 0x7fffffff;
  }
  return iVar1;
}

