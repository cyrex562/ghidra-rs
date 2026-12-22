
void sqlite3MaterializeView_constprop_0
               (long *param_1,undefined8 *param_2,long param_3,uint param_4,undefined8 param_5,
               undefined8 param_6)

{
  long lVar1;
  long lVar2;
  long *plVar3;
  undefined8 uVar4;
  long lVar5;
  undefined8 uVar6;
  int iVar7;
  long in_FS_OFFSET;
  undefined1 auVar8 [16];
  undefined1 local_68 [4];
  undefined8 local_64;
  undefined8 uStack_5c;
  undefined8 local_50;
  long local_40;
  
  auVar8 = ZEXT416(param_4);
  lVar1 = *param_1;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar5 = param_2[0xc];
  if (lVar5 == 0) {
    iVar7 = -0x8000;
  }
  else if (lVar5 == *(long *)(*(long *)(lVar1 + 0x20) + 0x18)) {
    iVar7 = 0;
  }
  else {
    iVar7 = 0;
    plVar3 = (long *)(*(long *)(lVar1 + 0x20) + 0x38);
    do {
      iVar7 = iVar7 + 1;
      lVar2 = *plVar3;
      plVar3 = plVar3 + 4;
    } while (lVar5 != lVar2);
  }
  uVar4 = 0;
  if (param_3 != 0) {
    uVar4 = exprDup(lVar1,param_3,0,0,param_5,param_6,auVar8);
  }
  lVar5 = sqlite3SrcListAppend(param_1,0,0,0);
  if (lVar5 != 0) {
    uVar6 = sqlite3DbStrDup(lVar1,*param_2);
    lVar2 = *(long *)(lVar1 + 0x20);
    *(undefined8 *)(lVar5 + 0x18) = uVar6;
    uVar6 = sqlite3DbStrDup(lVar1,*(undefined8 *)((long)iVar7 * 0x20 + lVar2));
    *(undefined8 *)(lVar5 + 0x10) = uVar6;
  }
  lVar5 = sqlite3SelectNew(param_1,0,lVar5,uVar4,0,0,0,0x20000,0);
  local_64 = auVar8._0_8_;
  uStack_5c = auVar8._8_8_;
  local_68[0] = 0xc;
  local_50 = 0;
  sqlite3Select(param_1,lVar5,local_68);
  if (lVar5 == 0) {
    if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
      return;
    }
  }
  else if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    clearSelect(lVar1,lVar5,1);
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

