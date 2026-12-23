
int __popcountti2(ulong128 param_1)

{
  return (uint)(byte)(POPCOUNT((char)param_1) + POPCOUNT(SUB161((undefined1  [16])param_1 >> 8,0)) +
                      POPCOUNT(SUB161((undefined1  [16])param_1 >> 0x10,0)) +
                      POPCOUNT(SUB161((undefined1  [16])param_1 >> 0x18,0)) +
                      POPCOUNT(SUB161((undefined1  [16])param_1 >> 0x20,0)) +
                      POPCOUNT(SUB161((undefined1  [16])param_1 >> 0x28,0)) +
                      POPCOUNT(SUB161((undefined1  [16])param_1 >> 0x30,0)) +
                      POPCOUNT(SUB161((undefined1  [16])param_1 >> 0x38,0)) +
                      POPCOUNT(SUB161((undefined1  [16])param_1 >> 0x40,0)) +
                      POPCOUNT(SUB161((undefined1  [16])param_1 >> 0x48,0)) +
                      POPCOUNT(SUB161((undefined1  [16])param_1 >> 0x50,0)) +
                      POPCOUNT(SUB161((undefined1  [16])param_1 >> 0x58,0)) +
                      POPCOUNT(SUB161((undefined1  [16])param_1 >> 0x60,0)) +
                      POPCOUNT(SUB161((undefined1  [16])param_1 >> 0x68,0)) +
                      POPCOUNT(SUB161((undefined1  [16])param_1 >> 0x70,0)) +
                     POPCOUNT(SUB161((undefined1  [16])param_1 >> 0x78,0)));
}

