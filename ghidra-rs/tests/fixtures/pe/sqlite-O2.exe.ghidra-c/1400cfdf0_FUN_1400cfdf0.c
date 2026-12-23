
longlong * FUN_1400cfdf0(longlong param_1,uint param_2)

{
  longlong *plVar1;
  
  plVar1 = realloc((uint *)(param_1 + -8),(longlong)(int)(param_2 + 8));
  if (plVar1 == (longlong *)0x0) {
    FUN_140005f90(7,(undefined1 (*) [16])"failed memory resize %u to %u bytes",
                  (double)(ulonglong)*(uint *)(param_1 + -8),(ulonglong)param_2);
    plVar1 = (longlong *)0x0;
  }
  else {
    *plVar1 = (longlong)(int)param_2;
    plVar1 = plVar1 + 1;
  }
  return plVar1;
}

