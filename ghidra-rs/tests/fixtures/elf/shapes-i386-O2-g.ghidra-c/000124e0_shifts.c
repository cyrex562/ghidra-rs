
/* WARNING: Unknown calling convention */

int shifts(int s,uint u,int n)

{
  return (u >> ((byte)n & 0x1f)) + s * 8 + (s >> ((byte)n & 0x1f)) + (u << ((byte)n & 7));
}

