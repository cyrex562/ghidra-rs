
int shifts(int s,uint u,int n)

{
  return (s >> (n & 0x1fU)) + (u >> (ulong)(n & 0x1f)) + s * 8 + (u << (ulong)(n & 7));
}

