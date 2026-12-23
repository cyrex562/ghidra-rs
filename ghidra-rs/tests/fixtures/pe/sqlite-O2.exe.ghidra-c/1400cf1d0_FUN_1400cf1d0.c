
undefined8 FUN_1400cf1d0(undefined8 *param_1)

{
  ushort uVar1;
  int iVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  longlong *plVar5;
  char *pcVar6;
  
  uVar3 = 1;
  if (*(char *)(*(longlong *)(param_1[3] + 0x90) + (longlong)*(int *)(param_1 + 4) * 0x18) == '@') {
    uVar1 = *(ushort *)
             (*(longlong *)(param_1[3] + 0x90) + (longlong)*(int *)(param_1 + 4) * 0x18 + 2);
    pcVar6 = "a generated column";
    if ((uVar1 & 8) == 0) {
      pcVar6 = "an index";
    }
    plVar5 = (longlong *)"a CHECK constraint";
    if ((uVar1 & 4) == 0) {
      plVar5 = (longlong *)pcVar6;
    }
    puVar4 = FUN_140005e30((undefined1 (*) [16])"non-deterministic use of %s() in %s",
                           *(double *)(param_1[1] + 0x38),plVar5,(longlong)pcVar6);
    *(undefined4 *)((longlong)param_1 + 0x24) = 1;
    FUN_14000d980((longlong *)*param_1,puVar4,-1,'\x01',(undefined *)0xffffffffffffffff);
    uVar3 = 0;
    if (puVar4 != (undefined8 *)0x0) {
      if (DAT_14011ca28 != 0) {
        iVar2 = (*DAT_14011ca60)(puVar4);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar4);
      uVar3 = 0;
    }
  }
  return uVar3;
}

