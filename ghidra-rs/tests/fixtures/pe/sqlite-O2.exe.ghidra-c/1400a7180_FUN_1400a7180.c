
ulonglong * FUN_1400a7180(ulonglong *param_1,ulonglong *param_2)

{
  ulonglong *puVar1;
  ulonglong *puVar2;
  ulonglong uVar3;
  
  if ((ulonglong *)*param_1 != (ulonglong *)0x0) {
    puVar2 = (ulonglong *)*param_1;
    do {
      if (((char)puVar2[2] == (char)param_2[2]) &&
         (*(char *)((longlong)puVar2 + 0x11) == *(char *)((longlong)param_2 + 0x11))) {
        if (((*(byte *)((longlong)puVar2 + 0x29) & 0x40) != 0) &&
           (((*(short *)((longlong)param_2 + 0x2e) == 0 && ((~(uint)param_2[5] & 0x201) == 0)) &&
            ((*param_2 & ~*puVar2) == 0)))) {
          return param_1;
        }
        uVar3 = *param_2 & *puVar2;
        if (((uVar3 == *puVar2) &&
            (*(short *)((longlong)puVar2 + 0x12) <= *(short *)((longlong)param_2 + 0x12))) &&
           ((*(short *)((longlong)puVar2 + 0x14) <= *(short *)((longlong)param_2 + 0x14) &&
            (*(short *)((longlong)puVar2 + 0x16) <= *(short *)((longlong)param_2 + 0x16))))) {
          return (ulonglong *)0x0;
        }
        if (((uVar3 == *param_2) &&
            (*(short *)((longlong)param_2 + 0x14) <= *(short *)((longlong)puVar2 + 0x14))) &&
           (*(short *)((longlong)param_2 + 0x16) <= *(short *)((longlong)puVar2 + 0x16))) {
          return param_1;
        }
      }
      puVar1 = puVar2 + 8;
      param_1 = puVar2 + 8;
      puVar2 = (ulonglong *)*puVar1;
    } while ((ulonglong *)*puVar1 != (ulonglong *)0x0);
  }
  return param_1;
}

