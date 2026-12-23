
int * sqlite3SrcListDup(long param_1,int *param_2,undefined4 param_3)

{
  int iVar1;
  int *piVar2;
  usize uVar3;
  ____u8 puVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  uint uVar7;
  long lVar8;
  int *piVar9;
  c_char *pcVar10;
  long lVar11;
  long lVar12;
  
  if (param_2 == (int *)0x0) {
    piVar2 = (int *)0x0;
  }
  else {
    uVar7 = *param_2 * 0x70 | 8;
    if (*param_2 < 1) {
      uVar7 = 0x78;
    }
    piVar2 = (int *)sqlite3DbMallocRawNN(param_1,(long)(int)uVar7);
    if (piVar2 != (int *)0x0) {
      iVar1 = *param_2;
      *piVar2 = iVar1;
      piVar2[1] = iVar1;
      if (0 < iVar1) {
        lVar12 = 0;
        lVar11 = 0;
        do {
          pcVar10 = *(c_char **)((long)param_2 + lVar11 + 0x10);
          *(undefined8 *)((long)piVar2 + lVar11 + 8) = *(undefined8 *)((long)param_2 + lVar11 + 8);
          if (pcVar10 == (c_char *)0x0) {
            puVar4 = (____u8)0x0;
          }
          else {
            uVar3 = strlen(pcVar10);
            if (param_1 == 0) {
              puVar4 = (____u8)sqlite3Malloc(uVar3 + 1);
            }
            else {
              puVar4 = (____u8)sqlite3DbMallocRawNN(param_1,uVar3 + 1);
            }
            if (puVar4 != (____u8)0x0) {
              memcpyFast(puVar4,pcVar10,uVar3 + 1);
            }
          }
          pcVar10 = *(c_char **)((long)param_2 + lVar11 + 0x18);
          *(____u8 *)((long)piVar2 + lVar11 + 0x10) = puVar4;
          if (pcVar10 == (c_char *)0x0) {
            puVar4 = (____u8)0x0;
          }
          else {
            uVar3 = strlen(pcVar10);
            if (param_1 == 0) {
              puVar4 = (____u8)sqlite3Malloc(uVar3 + 1);
            }
            else {
              puVar4 = (____u8)sqlite3DbMallocRawNN(param_1,uVar3 + 1);
            }
            if (puVar4 != (____u8)0x0) {
              memcpyFast(puVar4,pcVar10,uVar3 + 1);
            }
          }
          pcVar10 = *(c_char **)((long)param_2 + lVar11 + 0x20);
          *(____u8 *)((long)piVar2 + lVar11 + 0x18) = puVar4;
          if (pcVar10 == (c_char *)0x0) {
            puVar4 = (____u8)0x0;
          }
          else {
            uVar3 = strlen(pcVar10);
            if (param_1 == 0) {
              puVar4 = (____u8)sqlite3Malloc(uVar3 + 1);
            }
            else {
              puVar4 = (____u8)sqlite3DbMallocRawNN(param_1,uVar3 + 1);
            }
            if (puVar4 != (____u8)0x0) {
              memcpyFast(puVar4,pcVar10,uVar3 + 1);
            }
          }
          *(____u8 *)((long)piVar2 + lVar11 + 0x20) = puVar4;
          uVar7 = *(uint *)((long)param_2 + lVar11 + 0x44);
          *(uint *)((long)piVar2 + lVar11 + 0x44) = uVar7;
          *(undefined4 *)((long)piVar2 + lVar11 + 0x48) =
               *(undefined4 *)((long)param_2 + lVar11 + 0x48);
          *(undefined8 *)((long)piVar2 + lVar11 + 0x38) =
               *(undefined8 *)((long)param_2 + lVar11 + 0x38);
          if ((uVar7 >> 9 & 1) == 0) {
            uVar7 = uVar7 >> 8 & 0xffff;
          }
          else {
            pcVar10 = *(c_char **)((long)param_2 + lVar11 + 0x68);
            if (pcVar10 == (c_char *)0x0) {
              puVar4 = (____u8)0x0;
            }
            else {
              uVar3 = strlen(pcVar10);
              if (param_1 == 0) {
                puVar4 = (____u8)sqlite3Malloc(uVar3 + 1);
              }
              else {
                puVar4 = (____u8)sqlite3DbMallocRawNN(param_1,uVar3 + 1);
              }
              if (puVar4 != (____u8)0x0) {
                memcpyFast(puVar4,pcVar10,uVar3 + 1);
              }
            }
            uVar7 = (uint)*(ushort *)((long)piVar2 + lVar11 + 0x45);
            *(____u8 *)((long)piVar2 + lVar11 + 0x68) = puVar4;
          }
          piVar9 = *(int **)((long)param_2 + lVar11 + 0x70);
          *(int **)((long)piVar2 + lVar11 + 0x70) = piVar9;
          if ((uVar7 >> 7 & 1) != 0) {
            *piVar9 = *piVar9 + 1;
            uVar7 = (uint)*(ushort *)((long)piVar2 + lVar11 + 0x45);
          }
          if ((uVar7 >> 2 & 1) != 0) {
            uVar5 = sqlite3ExprListDup(param_1,*(undefined8 *)((long)param_2 + lVar11 + 0x68),
                                       param_3);
            *(undefined8 *)((long)piVar2 + lVar11 + 0x68) = uVar5;
          }
          lVar8 = *(long *)((long)param_2 + lVar11 + 0x28);
          *(long *)((long)piVar2 + lVar11 + 0x28) = lVar8;
          if (lVar8 != 0) {
            *(int *)(lVar8 + 0x2c) = *(int *)(lVar8 + 0x2c) + 1;
          }
          uVar5 = sqlite3SelectDup(param_1,*(undefined8 *)((long)param_2 + lVar11 + 0x30),param_3);
          lVar8 = *(long *)((long)param_2 + lVar11 + 0x50);
          *(undefined8 *)((long)piVar2 + lVar11 + 0x30) = uVar5;
          if (lVar8 == 0) {
            uVar5 = 0;
          }
          else {
            uVar5 = exprDup(param_1,lVar8,param_3,0);
          }
          uVar6 = *(undefined8 *)((long)param_2 + lVar11 + 0x58);
          *(undefined8 *)((long)piVar2 + lVar11 + 0x50) = uVar5;
          uVar5 = sqlite3IdListDup(param_1,uVar6);
          iVar1 = *param_2;
          uVar6 = *(undefined8 *)((long)param_2 + lVar11 + 0x60);
          lVar12 = lVar12 + 1;
          *(undefined8 *)((long)piVar2 + lVar11 + 0x58) = uVar5;
          *(undefined8 *)((long)piVar2 + lVar11 + 0x60) = uVar6;
          lVar11 = lVar11 + 0x70;
        } while (lVar12 < iVar1);
      }
    }
  }
  return piVar2;
}

