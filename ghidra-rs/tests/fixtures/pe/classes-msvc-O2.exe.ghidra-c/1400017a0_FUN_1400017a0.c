
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

longlong * FUN_1400017a0(longlong *param_1,uint param_2)

{
  longlong lVar1;
  code *pcVar2;
  char *pcVar3;
  longlong *plVar4;
  undefined8 ****ppppuVar5;
  undefined1 auStackY_98 [32];
  undefined8 ****local_58 [2];
  ulonglong local_48;
  ulonglong local_40;
  char local_23 [3];
  ulonglong local_20;
  
  local_20 = DAT_140006040 ^ (ulonglong)auStackY_98;
  *param_1 = 0;
  param_1[1] = 0;
  param_1[2] = 2;
  param_1[3] = 0xf;
  *(undefined2 *)param_1 = 0x3d6e;
  *(undefined1 *)((longlong)param_1 + 2) = 0;
  if ((int)param_2 < 0) {
    pcVar3 = FUN_1400012c0(local_23,-param_2);
    pcVar3 = pcVar3 + -1;
    *pcVar3 = '-';
  }
  else {
    pcVar3 = FUN_1400012c0(local_23,param_2);
  }
  FUN_140001000(local_58,pcVar3,local_23);
  ppppuVar5 = local_58;
  if (0xf < local_40) {
    ppppuVar5 = local_58[0];
  }
  lVar1 = param_1[2];
  if ((ulonglong)(param_1[3] - lVar1) < local_48) {
    FUN_140001130(param_1,local_48,0,ppppuVar5,local_48);
  }
  else {
    param_1[2] = lVar1 + local_48;
    if ((ulonglong)param_1[3] < 0x10) {
      plVar4 = param_1;
    }
    else {
      plVar4 = (longlong *)*param_1;
    }
    memmove((void *)((longlong)plVar4 + lVar1),ppppuVar5,local_48);
    *(undefined1 *)((longlong)plVar4 + lVar1 + local_48) = 0;
  }
  if (0xf < local_40) {
    ppppuVar5 = local_58[0];
    if ((0xfff < local_40 + 1) &&
       (ppppuVar5 = (undefined8 ****)local_58[0][-1],
       0x1f < (ulonglong)((longlong)local_58[0] + (-8 - (longlong)ppppuVar5)))) {
      pcVar2 = (code *)swi(0x29);
      (*pcVar2)(5);
      pcVar2 = (code *)swi(3);
      plVar4 = (longlong *)(*pcVar2)();
      return plVar4;
    }
    free(ppppuVar5);
  }
  return param_1;
}

