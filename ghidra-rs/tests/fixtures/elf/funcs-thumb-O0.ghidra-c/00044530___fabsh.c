
/* WARNING: Unknown calling convention */

f16 __fabsh(f16 a)

{
  return (f16)(float)((ushort)a & 0x7fff);
}

