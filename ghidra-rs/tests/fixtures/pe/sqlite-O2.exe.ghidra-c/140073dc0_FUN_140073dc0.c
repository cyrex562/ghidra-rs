
void FUN_140073dc0(longlong param_1)

{
  longlong *plVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  
  if (0 < *(int *)(param_1 + 0x88)) {
    plVar1 = *(longlong **)(param_1 + 0x10);
    lVar3 = 0x10;
    lVar4 = 0;
    do {
      lVar2 = *(longlong *)(param_1 + 0x90);
      FUN_140073cc0(plVar1,0xa7,*(undefined4 *)(lVar2 + -0x10 + lVar3),
                    *(undefined4 *)(lVar2 + -0xc + lVar3),(uint)*(byte *)(lVar2 + -8 + lVar3),
                    *(longlong **)(lVar2 + lVar3),0xffffffff);
      lVar4 = lVar4 + 1;
      lVar3 = lVar3 + 0x18;
    } while (lVar4 < *(int *)(param_1 + 0x88));
  }
  return;
}

