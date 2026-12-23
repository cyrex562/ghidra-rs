
void FUN_1400c0030(longlong *param_1,int param_2,longlong param_3,undefined8 param_4)

{
  char cVar1;
  undefined4 uVar2;
  longlong *plVar3;
  int iVar4;
  int iVar5;
  longlong lVar6;
  longlong lVar7;
  undefined1 uVar8;
  longlong lVar9;
  undefined8 local_res20;
  undefined8 *local_40;
  
  lVar9 = 0;
  local_res20 = param_4;
  local_40 = &local_res20;
  do {
    while( true ) {
      cVar1 = *(char *)(param_3 + lVar9);
      iVar4 = (int)lVar9;
      if (cVar1 == 'i') break;
      if (cVar1 != 's') {
        if (cVar1 == '\0') {
          iVar5 = (int)param_1[0x13];
          lVar9 = (longlong)iVar5;
          if (iVar5 < *(int *)((longlong)param_1 + 0x9c)) {
            *(int *)(param_1 + 0x13) = iVar5 + 1;
            lVar6 = param_1[0x12];
            *(undefined4 *)(lVar6 + lVar9 * 0x18) = 0x52;
            *(int *)(lVar6 + 4 + lVar9 * 0x18) = param_2;
            *(int *)(lVar6 + 8 + lVar9 * 0x18) = iVar4;
            *(undefined4 *)(lVar6 + 0xc + lVar9 * 0x18) = 0;
            *(undefined8 *)(lVar6 + 0x10 + lVar9 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)param_1,0x52,param_2,iVar4,0);
          }
        }
        return;
      }
      plVar3 = (longlong *)*local_40;
      uVar8 = 0x49;
      if (plVar3 != (longlong *)0x0) {
        uVar8 = 0x74;
      }
      iVar5 = (int)param_1[0x13];
      if (iVar5 < *(int *)((longlong)param_1 + 0x9c)) {
        lVar7 = (longlong)iVar5;
        *(int *)(param_1 + 0x13) = iVar5 + 1;
        lVar6 = param_1[0x12];
        *(undefined1 *)(lVar6 + lVar7 * 0x18) = uVar8;
        *(undefined2 *)(lVar6 + 2 + lVar7 * 0x18) = 0;
        *(undefined4 *)(lVar6 + 4 + lVar7 * 0x18) = 0;
        *(int *)(lVar6 + 8 + lVar7 * 0x18) = param_2 + iVar4;
        *(undefined4 *)(lVar6 + 0xc + lVar7 * 0x18) = 0;
        *(undefined8 *)(lVar6 + 0x10 + lVar7 * 0x18) = 0;
        *(undefined1 *)(lVar6 + 1 + lVar7 * 0x18) = 0;
      }
      else {
        iVar5 = FUN_1400535b0((longlong)param_1,uVar8,0,param_2 + iVar4,0);
      }
      if (*(char *)(*param_1 + 99) == '\0') {
        if (iVar5 < 0) {
          iVar5 = (int)param_1[0x13] + -1;
        }
        FUN_1400537b0(param_1,(longlong)iVar5 * 0x18 + param_1[0x12],plVar3,0);
        lVar9 = lVar9 + 1;
        local_40 = local_40 + 1;
      }
      else {
LAB_1400c0099:
        local_40 = local_40 + 1;
        lVar9 = lVar9 + 1;
      }
    }
    uVar2 = *(undefined4 *)local_40;
    iVar5 = (int)param_1[0x13];
    lVar6 = (longlong)iVar5;
    if (iVar5 < *(int *)((longlong)param_1 + 0x9c)) {
      *(int *)(param_1 + 0x13) = iVar5 + 1;
      lVar7 = param_1[0x12];
      *(undefined4 *)(lVar7 + lVar6 * 0x18) = 0x46;
      *(undefined4 *)(lVar7 + 4 + lVar6 * 0x18) = uVar2;
      *(int *)(lVar7 + 8 + lVar6 * 0x18) = param_2 + iVar4;
      *(undefined4 *)(lVar7 + 0xc + lVar6 * 0x18) = 0;
      *(undefined8 *)(lVar7 + 0x10 + lVar6 * 0x18) = 0;
      goto LAB_1400c0099;
    }
    FUN_1400535b0((longlong)param_1,0x46,uVar2,param_2 + iVar4,0);
    lVar9 = lVar9 + 1;
    local_40 = local_40 + 1;
  } while( true );
}

