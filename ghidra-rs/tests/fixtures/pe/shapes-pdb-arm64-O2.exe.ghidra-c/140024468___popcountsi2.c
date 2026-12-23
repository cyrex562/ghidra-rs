
int __popcountsi2(int param_1)

{
  return (uint)(byte)(POPCOUNT((char)param_1) + POPCOUNT((char)((uint)param_1 >> 8)) +
                      POPCOUNT((char)((uint)param_1 >> 0x10)) +
                     POPCOUNT((char)((uint)param_1 >> 0x18)));
}

