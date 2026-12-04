
char * FUN_14004af90(longlong *param_1,undefined8 param_2,char *param_3,char *param_4)

{
  char cVar1;
  longlong *_Memory;
  char *pcVar2;
  undefined8 *puVar3;
  ulonglong uVar4;
  longlong *plVar5;
  
  if ((char *)param_1[1] == (char *)*param_1) {
LAB_14004b00f:
    pcVar2 = (char *)FUN_14003f690(param_1);
    return pcVar2;
  }
  cVar1 = *(char *)*param_1;
  if (cVar1 == 'D') {
    pcVar2 = (char *)FUN_14003f560(param_1,param_2,param_3,param_4);
  }
  else {
    if (cVar1 != 'T') goto LAB_14004b00f;
    pcVar2 = FUN_14003f190(param_1,param_2,param_3,param_4);
  }
  if (pcVar2 == (char *)0x0) {
    pcVar2 = (char *)0x0;
  }
  else {
    plVar5 = (longlong *)param_1[0x26];
    if (plVar5 == (longlong *)param_1[0x27]) {
      _Memory = (longlong *)param_1[0x25];
      uVar4 = (longlong)plVar5 - (longlong)_Memory;
      if (_Memory == param_1 + 0x28) {
        puVar3 = malloc(uVar4 * 2);
        if (puVar3 == (undefined8 *)0x0) goto LAB_14004b08c;
        FUN_140012980(puVar3,_Memory,uVar4);
        param_1[0x25] = (longlong)puVar3;
      }
      else {
        puVar3 = realloc(_Memory,uVar4 * 2);
        param_1[0x25] = (longlong)puVar3;
        if (puVar3 == (undefined8 *)0x0) {
LAB_14004b08c:
                    /* WARNING: Subroutine does not return */
          abort();
        }
      }
      plVar5 = (longlong *)((longlong)puVar3 + uVar4);
      param_1[0x27] = (longlong)(puVar3 + ((longlong)uVar4 >> 2));
    }
    param_1[0x26] = (longlong)(plVar5 + 1);
    *plVar5 = (longlong)pcVar2;
  }
  return pcVar2;
}

