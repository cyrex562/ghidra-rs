
void FUN_1400361a0(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  longlong lVar1;
  uint *puVar2;
  undefined *puVar3;
  longlong *plVar4;
  undefined8 uVar5;
  longlong lVar6;
  uint *puVar7;
  ulonglong uVar8;
  longlong *local_28;
  
  plVar4 = (longlong *)FUN_140036100();
  if ((plVar4 == (longlong *)0x0) || (lVar1 = *plVar4, lVar1 == 0)) {
                    /* WARNING: Subroutine does not return */
    FUN_140036120("terminating",param_2,param_3,param_4);
  }
  uVar5 = FUN_140004f00((ulonglong *)(lVar1 + 0x60));
  if ((char)uVar5 == '\0') {
                    /* WARNING: Subroutine does not return */
    FUN_140036120("terminating due to %s foreign exception",PTR_s_uncaught_14006f068,param_3,param_4
                 );
  }
  lVar6 = FUN_140004ef0((ulonglong *)(lVar1 + 0x60));
  if (lVar6 == 0x434c4e47432b2b01) {
    local_28 = *(longlong **)(lVar1 + 8);
  }
  else {
    local_28 = (longlong *)(lVar1 + 0xa0);
  }
  plVar4 = *(longlong **)(lVar1 + 0x10);
  puVar2 = (uint *)plVar4[1];
  uVar5 = 0;
  puVar7 = (uint *)FUN_140036f60(puVar2,0,(undefined8 *)0x0,(undefined1 **)0x0);
  if (puVar7 == (uint *)0x0) {
    puVar7 = puVar2;
  }
  uVar8 = FUN_140003480(0x1400551b8,plVar4,&local_28);
  puVar3 = PTR_s_uncaught_14006f068;
  if ((char)uVar8 == '\0') {
                    /* WARNING: Subroutine does not return */
    FUN_140036120("terminating due to %s exception of type %s",PTR_s_uncaught_14006f068,puVar7,uVar5
                 );
  }
  uVar5 = (**(code **)(*local_28 + 0x10))();
                    /* WARNING: Subroutine does not return */
  FUN_140036120("terminating due to %s exception of type %s: %s",puVar3,puVar7,uVar5);
}

