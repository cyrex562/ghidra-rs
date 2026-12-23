
void FUN_140062560(longlong param_1,int param_2,undefined8 *param_3,int param_4)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  byte bVar3;
  ulonglong uVar4;
  byte *pbVar5;
  byte bVar6;
  int iVar7;
  uint local_34;
  
  local_34 = 0;
  iVar7 = 0;
  if ((param_3 != (undefined8 *)0x0) &&
     (((param_2 != 0x9a || ((byte *)*param_3 == (byte *)0x0)) ||
      (uVar1 = FUN_14004f7b0((byte *)*param_3,&local_34), (int)uVar1 == 0)))) {
    iVar7 = *(int *)(param_3 + 1) + 1;
  }
  puVar2 = FUN_14001cfd0(param_1,(longlong)iVar7 + 0x48);
  if (puVar2 == (undefined8 *)0x0) {
    return;
  }
  *puVar2 = 0;
  puVar2[1] = 0;
  puVar2[6] = 0;
  puVar2[7] = 0;
  puVar2[4] = 0;
  puVar2[5] = 0;
  puVar2[2] = 0;
  puVar2[3] = 0;
  puVar2[8] = 0;
  *(char *)puVar2 = (char)param_2;
  *(undefined2 *)((longlong)puVar2 + 0x32) = 0xffff;
  if (param_3 != (undefined8 *)0x0) {
    if (iVar7 == 0) {
      *(uint *)((longlong)puVar2 + 4) = (uint)(local_34 == 0) * 0x10000000 + 0x10800400;
      *(uint *)(puVar2 + 1) = local_34;
    }
    else {
      pbVar5 = (byte *)(puVar2 + 9);
      puVar2[1] = pbVar5;
      if ((ulonglong)*(uint *)(param_3 + 1) == 0) {
        uVar4 = 0;
      }
      else {
        FUN_1400d2d90((undefined8 *)pbVar5,(undefined8 *)*param_3,(ulonglong)*(uint *)(param_3 + 1))
        ;
        uVar4 = (ulonglong)*(uint *)(param_3 + 1);
      }
      pbVar5[uVar4] = 0;
      if ((param_4 != 0) && (bVar6 = *pbVar5, (char)(&DAT_1400fd560)[bVar6] < '\0')) {
        *(uint *)((longlong)puVar2 + 4) = (uint)(bVar6 == 0x22) << 6 | 0x4000000;
        bVar3 = 0x5d;
        if (bVar6 != 0x5b) {
          bVar3 = bVar6;
        }
        iVar7 = 1;
        uVar4 = 0;
        do {
          bVar6 = pbVar5[iVar7];
          if (pbVar5[iVar7] == bVar3) {
            if (*(byte *)((longlong)puVar2 + (longlong)iVar7 + 0x49) != bVar3) goto LAB_1400626bc;
            iVar7 = iVar7 + 1;
            bVar6 = bVar3;
          }
          pbVar5[uVar4] = bVar6;
          uVar4 = uVar4 + 1;
          iVar7 = iVar7 + 1;
        } while( true );
      }
    }
  }
LAB_1400626c2:
  *(undefined4 *)(puVar2 + 5) = 1;
  return;
LAB_1400626bc:
  pbVar5[uVar4 & 0xffffffff] = 0;
  goto LAB_1400626c2;
}

