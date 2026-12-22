
ulong * whereLoopFindLesser(ulong *param_1,ulong *param_2)

{
  ulong uVar1;
  ulong uVar2;
  ulong *puVar3;
  ulong uVar4;
  
  puVar3 = (ulong *)*param_1;
  if (puVar3 == (ulong *)0x0) {
    return param_1;
  }
  do {
    if (((char)puVar3[2] == (char)param_2[2]) &&
       (*(char *)((long)puVar3 + 0x11) == *(char *)((long)param_2 + 0x11))) {
      uVar1 = *puVar3;
      uVar2 = *param_2;
      uVar4 = uVar1 & uVar2;
      if (((*(byte *)((long)puVar3 + 0x29) & 0x40) == 0) ||
         ((*(short *)((long)param_2 + 0x2e) != 0 || ((~(uint)param_2[5] & 0x201) != 0)))) {
        if ((uVar1 == uVar4) &&
           (*(short *)((long)puVar3 + 0x12) <= *(short *)((long)param_2 + 0x12))) goto LAB_00405245;
LAB_004051b8:
        if ((uVar2 == uVar4) &&
           (*(short *)((long)param_2 + 0x14) <= *(short *)((long)puVar3 + 0x14))) {
LAB_00405276:
          if (*(short *)((long)param_2 + 0x16) <= *(short *)((long)puVar3 + 0x16)) {
            return param_1;
          }
        }
      }
      else {
        if (uVar2 == uVar4) {
          return param_1;
        }
        if ((uVar1 == uVar4) &&
           (*(short *)((long)puVar3 + 0x12) <= *(short *)((long)param_2 + 0x12))) {
LAB_00405245:
          if (*(short *)((long)puVar3 + 0x14) <= *(short *)((long)param_2 + 0x14)) {
            if (*(short *)((long)puVar3 + 0x16) <= *(short *)((long)param_2 + 0x16)) {
              return (ulong *)0x0;
            }
            goto LAB_004051b8;
          }
          if (uVar2 != uVar4) goto LAB_004051e0;
          goto LAB_00405276;
        }
      }
    }
LAB_004051e0:
    param_1 = puVar3 + 8;
    puVar3 = (ulong *)puVar3[8];
    if (puVar3 == (ulong *)0x0) {
      return param_1;
    }
  } while( true );
}

