
void FUN_140077c70(longlong *param_1,byte *param_2,int *param_3)

{
  byte bVar1;
  ulonglong uVar2;
  uint uVar3;
  byte *pbVar4;
  uint uVar5;
  undefined1 local_50 [8];
  code *local_48;
  code *local_40;
  short local_2c;
  undefined4 local_28;
  
  do {
    if (param_2 == (byte *)0x0) {
      param_2 = (byte *)0x0;
LAB_140077c8a:
      if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
        uVar5 = (int)param_1[7] + 1;
        *(uint *)(param_1 + 7) = uVar5;
      }
      else {
        bVar1 = *(char *)((longlong)param_1 + 0x1f) - 1;
        *(byte *)((longlong)param_1 + 0x1f) = bVar1;
        uVar5 = *(uint *)((longlong)param_1 + (ulonglong)bVar1 * 4 + 200);
      }
      uVar2 = FUN_140074a40((ulonglong *)param_1,param_2,(ulonglong)uVar5);
      if ((uint)uVar2 == uVar5) {
        uVar3 = uVar5;
      }
      else {
        uVar3 = 0;
        if (uVar5 != 0) {
          bVar1 = *(byte *)((longlong)param_1 + 0x1f);
          if ((ulonglong)bVar1 < 8) {
            *(byte *)((longlong)param_1 + 0x1f) = bVar1 + 1;
            *(uint *)((longlong)param_1 + (ulonglong)bVar1 * 4 + 200) = uVar5;
          }
        }
      }
      *param_3 = uVar3;
      return;
    }
    if ((*(uint *)(param_2 + 4) & 0x41000) == 0) {
      if ((*(char *)((longlong)param_1 + 0x23) != '\0') && (*param_2 != 0xaf)) {
        local_2c = 2;
        local_48 = FUN_14007bef0;
        local_40 = FUN_14007c060;
        local_28 = 0;
        FUN_14007c080((longlong)local_50,(longlong)param_2);
        if (local_2c != 0) {
          *param_3 = 0;
          FUN_140077ee0(param_1,param_2,0xffffffff);
          return;
        }
      }
      goto LAB_140077c8a;
    }
    if ((*(uint *)(param_2 + 4) & 0x40000) == 0) {
      pbVar4 = param_2 + 0x10;
    }
    else {
      pbVar4 = (byte *)(*(longlong *)(param_2 + 0x20) + 8);
    }
    param_2 = *(byte **)pbVar4;
  } while( true );
}

