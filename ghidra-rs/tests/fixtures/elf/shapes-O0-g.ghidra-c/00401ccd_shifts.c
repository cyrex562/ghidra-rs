
int shifts(int s,uint u,int n)

{
  byte bVar1;
  int n_local;
  uint u_local;
  int s_local;
  
  bVar1 = (byte)n;
  return (u << (bVar1 & 7)) + (s >> (bVar1 & 0x1f)) + (u >> (bVar1 & 0x1f)) + s * 8;
}

