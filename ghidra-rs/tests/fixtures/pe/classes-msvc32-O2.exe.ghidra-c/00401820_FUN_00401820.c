
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

undefined4 * __cdecl FUN_00401820(undefined4 *param_1,uint param_2)

{
  code *pcVar1;
  char *pcVar2;
  undefined4 ****ppppuVar3;
  undefined4 *puVar4;
  undefined4 uVar5;
  undefined4 ****local_44 [4];
  void *local_34;
  uint local_30;
  char local_17 [3];
  uint local_14;
  void *local_10;
  undefined1 *puStack_c;
  undefined4 local_8;
  
  puStack_c = &LAB_004034f6;
  local_10 = ExceptionList;
  local_14 = DAT_00406040 ^ (uint)(local_17 + 0x13);
  ExceptionList = &local_10;
  *param_1 = 0;
  param_1[1] = 0;
  param_1[2] = 0;
  param_1[3] = 0;
  param_1[4] = 2;
  param_1[5] = 0xf;
  *(undefined2 *)param_1 = 0x3d6e;
  *(undefined1 *)((int)param_1 + 2) = 0;
  local_8 = 0;
  puVar4 = param_1;
  if ((int)param_2 < 0) {
    pcVar2 = FUN_004013e0(local_17,-param_2);
    pcVar2[-1] = '-';
    pcVar2 = pcVar2 + -1;
  }
  else {
    pcVar2 = FUN_004013e0(local_17,param_2);
  }
  FUN_00401000(local_44,pcVar2,local_17);
  uVar5 = 7;
  ppppuVar3 = local_44;
  if (0xf < local_30) {
    ppppuVar3 = local_44[0];
  }
  local_8 = 1;
  FUN_00401120(param_1,ppppuVar3,local_34);
  if (0xf < local_30) {
    ppppuVar3 = local_44[0];
    if ((0xfff < local_30 + 1) &&
       (ppppuVar3 = (undefined4 ****)local_44[0][-1],
       0x1f < (uint)((int)local_44[0] + (-4 - (int)ppppuVar3)))) {
      pcVar1 = (code *)swi(0x29);
      (*pcVar1)();
      pcVar1 = (code *)swi(3);
      puVar4 = (undefined4 *)(*pcVar1)(puVar4,uVar5);
      return puVar4;
    }
    FUN_00402630(ppppuVar3);
  }
  ExceptionList = local_10;
  return param_1;
}

