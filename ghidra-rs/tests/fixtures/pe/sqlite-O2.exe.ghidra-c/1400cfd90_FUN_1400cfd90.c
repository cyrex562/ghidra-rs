
longlong * FUN_1400cfd90(uint param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  longlong *plVar1;
  
  plVar1 = malloc((longlong)(int)(param_1 + 8));
  if (plVar1 == (longlong *)0x0) {
    FUN_140005f90(7,(undefined1 (*) [16])"failed to allocate %u bytes of memory",
                  (double)(ulonglong)param_1,param_4);
    plVar1 = (longlong *)0x0;
  }
  else {
    *plVar1 = (longlong)(int)param_1;
    plVar1 = plVar1 + 1;
  }
  return plVar1;
}

