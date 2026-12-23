
void sqlite3ExprAlloc(undefined8 param_1,int param_2,long *param_3,int param_4)

{
  byte *pbVar1;
  byte bVar2;
  int iVar3;
  undefined8 *puVar4;
  ulong uVar5;
  undefined4 uVar6;
  ulong uVar7;
  byte bVar8;
  int local_34;
  
  local_34 = 0;
  if ((param_3 == (long *)0x0) ||
     (((param_2 == 0x9a && (*param_3 != 0)) &&
      (iVar3 = sqlite3GetInt32(*param_3,&local_34), iVar3 != 0)))) {
    iVar3 = 0;
  }
  else {
    iVar3 = (int)param_3[1] + 1;
  }
  puVar4 = (undefined8 *)sqlite3DbMallocRawNN(param_1,(long)iVar3 + 0x48);
  if (puVar4 != (undefined8 *)0x0) {
    puVar4[8] = 0;
    puVar4[1] = 0;
    *puVar4 = 0;
    puVar4[3] = 0;
    puVar4[2] = 0;
    puVar4[5] = 0;
    puVar4[4] = 0;
    puVar4[7] = 0;
    puVar4[6] = 0;
    *(char *)puVar4 = (char)param_2;
    *(undefined2 *)((long)puVar4 + 0x32) = 0xffff;
    if (param_3 != (long *)0x0) {
      if (iVar3 == 0) {
        uVar6 = 0x20800400;
        if (local_34 != 0) {
          uVar6 = 0x10800400;
        }
        *(undefined4 *)((long)puVar4 + 4) = uVar6;
        *(int *)(puVar4 + 1) = local_34;
      }
      else {
        pbVar1 = (byte *)(puVar4 + 9);
        puVar4[1] = pbVar1;
        if (*(uint *)(param_3 + 1) == 0) {
          *pbVar1 = 0;
        }
        else {
          memcpyFast((____u8)(puVar4 + 9),(____const_u8)*param_3,(ulong)*(uint *)(param_3 + 1));
          pbVar1[*(uint *)(param_3 + 1)] = 0;
        }
        if ((param_4 != 0) && (bVar8 = *pbVar1, (char)sqlite3CtypeMap[bVar8] < '\0')) {
          uVar6 = 0x4000040;
          uVar5 = 0;
          if (bVar8 != 0x22) {
            uVar6 = 0x4000000;
          }
          *(undefined4 *)((long)puVar4 + 4) = uVar6;
          bVar2 = 0x5d;
          if (bVar8 != 0x5b) {
            bVar2 = bVar8;
          }
          uVar7 = 1;
          while( true ) {
            bVar8 = pbVar1[(int)uVar7];
            if ((pbVar1[(int)uVar7] == bVar2) &&
               (uVar7 = (long)(int)uVar7 + 1, bVar8 = bVar2, pbVar1[uVar7] != bVar2)) break;
            pbVar1[uVar5] = bVar8;
            uVar5 = uVar5 + 1;
            uVar7 = (ulong)((int)uVar7 + 1);
          }
          pbVar1[uVar5 & 0xffffffff] = 0;
        }
      }
    }
    *(undefined4 *)(puVar4 + 5) = 1;
  }
  return;
}

