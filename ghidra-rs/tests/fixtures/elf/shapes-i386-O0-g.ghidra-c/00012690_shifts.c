
/* WARNING: Unknown calling convention */

int shifts(int s,uint u,int n)

{
  byte bVar1;
  
  bVar1 = (byte)n;
  return (s >> (bVar1 & 0x1f)) + (u >> (bVar1 & 0x1f)) + s * 8 + (u << (bVar1 & 7));
}

