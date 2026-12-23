
void sqlite3CodeRowTrigger
               (long *param_1,long *param_2,uint param_3,uint *param_4,uint param_5,
               undefined8 param_6,undefined4 param_7,int param_8,undefined4 param_9)

{
  int iVar1;
  long *plVar2;
  byte bVar3;
  long lVar4;
  long *plVar5;
  ulong uVar6;
  ulong uVar7;
  byte *pbVar8;
  byte *pbVar9;
  ushort uVar10;
  long lVar11;
  
  if (param_2 != (long *)0x0) {
    do {
      if (((param_3 == *(byte *)(param_2 + 2)) ||
          (((*(char *)((long)param_2 + 0x12) != '\0' && (param_3 == 0x80)) &&
           (*(byte *)(param_2 + 2) == 0x7e)))) && (param_5 == *(byte *)((long)param_2 + 0x11))) {
        if ((param_4 == (uint *)0x0) || (plVar5 = (long *)param_2[4], plVar5 == (long *)0x0)) {
LAB_010d8370:
          if (*(char *)((long)param_2 + 0x12) == '\0') {
            lVar11 = param_1[2];
            plVar5 = (long *)param_1[0x14];
            if (lVar11 == 0) {
              if ((plVar5 == (long *)0x0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
                *(undefined1 *)((long)param_1 + 0x23) = 1;
              }
              lVar11 = sqlite3VdbeCreate(param_1);
              plVar5 = (long *)param_1[0x14];
            }
            plVar2 = param_1;
            if (plVar5 != (long *)0x0) {
              plVar2 = plVar5;
            }
            for (plVar5 = (long *)plVar2[0x2e]; plVar5 != (long *)0x0; plVar5 = (long *)plVar5[1]) {
              if (((long *)*plVar5 == param_2) && ((int)plVar5[3] == param_8)) goto LAB_010d8418;
            }
            plVar5 = (long *)codeRowTrigger(param_1,param_2,param_6,param_8);
            if (plVar5 != (long *)0x0) {
LAB_010d8418:
              if (*param_2 == 0) {
                uVar10 = 0;
              }
              else {
                uVar10 = (ushort)((*(byte *)(*param_1 + 0x31) & 0x20) == 0);
              }
              lVar4 = plVar5[2];
              iVar1 = (int)param_1[7] + 1;
              *(int *)(param_1 + 7) = iVar1;
              sqlite3VdbeAddOp4(lVar11,0x2f,param_7,param_9,iVar1,lVar4,0xfffffffc);
              if (0 < (int)*(uint *)(lVar11 + 0x98)) {
                *(ushort *)
                 (*(long *)(lVar11 + 0x90) + (ulong)*(uint *)(lVar11 + 0x98) * 0x18 + -0x16) =
                     uVar10;
              }
            }
          }
          else if (param_1[0x14] == 0) {
            codeReturningTrigger(param_1,param_2,param_6,param_7);
          }
        }
        else if (0 < (int)*param_4) {
          uVar6 = 0;
          do {
            if (0 < (int)*(uint *)(plVar5 + 1)) {
              uVar7 = 0;
LAB_010d8314:
              pbVar8 = *(byte **)(*plVar5 + uVar7 * 0x10);
              pbVar9 = *(byte **)(param_4 + uVar6 * 6 + 4);
              do {
                bVar3 = *pbVar8;
                if (bVar3 == *pbVar9) {
                  if (bVar3 == 0) goto LAB_010d8370;
                }
                else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar9])
                goto LAB_010d8354;
                pbVar8 = pbVar8 + 1;
                pbVar9 = pbVar9 + 1;
              } while( true );
            }
LAB_010d8360:
            uVar6 = uVar6 + 1;
          } while (uVar6 != *param_4);
        }
      }
      param_2 = (long *)param_2[8];
    } while (param_2 != (long *)0x0);
  }
  return;
LAB_010d8354:
  uVar7 = uVar7 + 1;
  if (uVar7 == *(uint *)(plVar5 + 1)) goto LAB_010d8360;
  goto LAB_010d8314;
}

