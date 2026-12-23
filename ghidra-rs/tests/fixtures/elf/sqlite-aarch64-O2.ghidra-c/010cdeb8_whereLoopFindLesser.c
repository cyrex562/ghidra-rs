
ulong * whereLoopFindLesser(ulong *param_1,ulong *param_2)

{
  ulong *puVar1;
  ulong uVar2;
  
  puVar1 = (ulong *)*param_1;
  if (puVar1 != (ulong *)0x0) {
    do {
      if (((char)puVar1[2] == (char)param_2[2]) &&
         (*(char *)((long)puVar1 + 0x11) == *(char *)((long)param_2 + 0x11))) {
        if (((*(byte *)((long)puVar1 + 0x29) >> 6 & 1) != 0) &&
           (((*(short *)((long)param_2 + 0x2e) == 0 &&
             ((((uint)param_2[5] ^ 0xffffffff) & 0x201) == 0)) &&
            ((*param_2 & (*puVar1 ^ 0xffffffffffffffff)) == 0)))) {
          return param_1;
        }
        uVar2 = *param_2 & *puVar1;
        if (((uVar2 == *puVar1) &&
            (*(short *)((long)puVar1 + 0x12) <= *(short *)((long)param_2 + 0x12))) &&
           ((*(short *)((long)puVar1 + 0x14) <= *(short *)((long)param_2 + 0x14) &&
            (*(short *)((long)puVar1 + 0x16) <= *(short *)((long)param_2 + 0x16))))) {
          return (ulong *)0x0;
        }
        if (((uVar2 == *param_2) &&
            (*(short *)((long)param_2 + 0x14) <= *(short *)((long)puVar1 + 0x14))) &&
           (*(short *)((long)param_2 + 0x16) <= *(short *)((long)puVar1 + 0x16))) {
          return param_1;
        }
      }
      param_1 = puVar1 + 8;
      puVar1 = (ulong *)*param_1;
    } while (puVar1 != (ulong *)0x0);
  }
  return param_1;
}

