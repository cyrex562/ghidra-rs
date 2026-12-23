
/* WARNING: Restarted to delay deadcode elimination for space: stack */

undefined8
FUN_140017230(longlong param_1,undefined4 param_2,longlong *param_3,uint *param_4,int param_5)

{
  ulonglong uVar1;
  longlong lVar2;
  undefined8 uVar3;
  undefined *puVar4;
  ulonglong uVar5;
  int local_res18;
  uint local_res20;
  
  switch(param_2) {
  case 1000:
    **(undefined8 **)(param_1 + 0x20) = param_3;
    return 0;
  case 0x3e9:
    local_res20 = (uint)param_4;
    uVar3 = FUN_1400173f0(param_1,param_3,local_res20,param_5);
    return uVar3;
  case 0x3ea:
    puVar4 = &DAT_1400fdb50;
    break;
  case 0x3eb:
    puVar4 = &DAT_1400fdb58;
    break;
  case 0x3ec:
    puVar4 = &DAT_1400fdb68;
    break;
  case 0x3ed:
    puVar4 = &DAT_1400fdb70;
    break;
  case 0x3ee:
    puVar4 = &DAT_1400fdb78;
    break;
  case 0x3ef:
    puVar4 = &DAT_1400fdb80;
    break;
  case 0x3f0:
    puVar4 = &DAT_1400fdb88;
    break;
  case 0x3f1:
    puVar4 = &DAT_1400fdb90;
    break;
  case 0x3f2:
    puVar4 = &DAT_1400fdb98;
    break;
  case 0x3f3:
    puVar4 = &DAT_1400fdba0;
    break;
  case 0x3f4:
    puVar4 = &DAT_1400fdba8;
    break;
  case 0x3f5:
    puVar4 = &DAT_1400fdbb8;
    break;
  case 0x3f6:
    puVar4 = &DAT_1400fdbb0;
    break;
  case 0x3f7:
    puVar4 = &DAT_1400fdb60;
    break;
  case 0x3f8:
    puVar4 = &DAT_1400fdbc0;
    break;
  case 0x3f9:
    puVar4 = &DAT_1400fdbc8;
    break;
  default:
    return 1;
  }
  local_res18 = (int)param_3;
  uVar1 = *(ulonglong *)(param_1 + 0x30);
  if (local_res18 < 1) {
    if (local_res18 != 0) goto LAB_1400173c3;
    uVar5 = ~(ulonglong)*(uint *)(puVar4 + 4) & uVar1;
  }
  else {
    uVar5 = *(uint *)(puVar4 + 4) | uVar1;
  }
  *(ulonglong *)(param_1 + 0x30) = uVar5;
  if (uVar1 != uVar5) {
    for (lVar2 = *(longlong *)(param_1 + 8); lVar2 != 0; lVar2 = *(longlong *)(lVar2 + 0x10)) {
      *(uint *)(lVar2 + 0xd0) = *(uint *)(lVar2 + 0xd0) & 0xfffffffc | 1;
    }
  }
LAB_1400173c3:
  if (param_4 != (uint *)0x0) {
    *param_4 = (uint)((*(uint *)(puVar4 + 4) & *(uint *)(param_1 + 0x30)) != 0);
  }
  return 0;
}

