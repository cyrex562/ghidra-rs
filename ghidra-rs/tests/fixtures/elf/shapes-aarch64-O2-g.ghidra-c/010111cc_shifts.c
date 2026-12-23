
int shifts(int s,uint u,int n)

{
  return (u >> (ulong)(n & 0x1f)) + s * 8 + (s >> (n & 0x1fU)) + (u << (ulong)(n & 7));
}

