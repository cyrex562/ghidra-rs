
void FUN_14000c500(longlong *param_1,uint param_2,int param_3)

{
  longlong *plVar1;
  longlong lVar2;
  int iVar3;
  uint uVar4;
  longlong lVar5;
  longlong local_20;
  
  plVar1 = (longlong *)param_1[1];
  plVar1[1] = *param_1;
  if (param_2 == 0) {
    if ((byte *)plVar1[2] == (byte *)0x0) goto LAB_14000c526;
    param_2 = FUN_14002cfc0((byte *)plVar1[2],0,(byte *)0x0);
    param_3 = 0;
    if (param_2 == 0) goto LAB_14000c526;
  }
  FUN_14002f760(param_1,param_2,param_3);
LAB_14000c526:
  if ((char)param_1[2] == '\x02') {
    FUN_140026690((longlong *)*plVar1);
    iVar3 = (**(code **)(*plVar1 + 0x108))(*plVar1,1,&local_20,0);
    if (iVar3 == 0) {
      lVar2 = *(longlong *)(local_20 + 0x10);
      if (*(int *)(lVar2 + 4) == 1) {
        lVar5 = *(longlong *)(lVar2 + 0x50);
      }
      else {
        lVar5 = *(longlong *)(local_20 + 8);
        *(longlong *)(lVar2 + 0x50) = lVar5;
        *(longlong *)(lVar2 + 0x70) = local_20;
        *(longlong **)(lVar2 + 0x48) = plVar1;
        *(undefined4 *)(lVar2 + 4) = 1;
        *(undefined1 *)(lVar2 + 9) = 100;
      }
      uVar4 = *(uint *)(lVar5 + 0x1c);
      uVar4 = uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 | uVar4 << 0x18;
      if (uVar4 == 0) {
        uVar4 = *(uint *)(*plVar1 + 0x20);
      }
      *(uint *)(plVar1 + 8) = uVar4;
      FUN_14002b730(lVar2);
    }
    *(undefined1 *)((longlong)plVar1 + 0x24) = 1;
    FUN_140027dd0(plVar1[0xc]);
    plVar1[0xc] = 0;
  }
  FUN_14002cb20(param_1);
  return;
}

