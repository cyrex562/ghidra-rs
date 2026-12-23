
uint sqlite3TriggerColmask
               (long param_1,long param_2,uint *param_3,ulong param_4,byte param_5,
               undefined8 param_6,int param_7)

{
  long lVar1;
  byte bVar2;
  char cVar3;
  long *plVar4;
  ulong uVar5;
  ulong uVar6;
  byte *pbVar7;
  byte *pbVar8;
  uint uVar9;
  
  cVar3 = '\x7f';
  if (param_3 != (uint *)0x0) {
    cVar3 = -0x80;
  }
  if (param_2 == 0) {
    uVar9 = 0;
  }
  else {
    uVar9 = 0;
    do {
      if ((cVar3 == *(char *)(param_2 + 0x10)) && ((param_5 & *(byte *)(param_2 + 0x11)) != 0)) {
        if ((param_3 == (uint *)0x0) || (plVar4 = *(long **)(param_2 + 0x20), plVar4 == (long *)0x0)
           ) {
LAB_010d7d08:
          if (*(char *)(param_2 + 0x12) == '\0') {
            lVar1 = param_1;
            if (*(long *)(param_1 + 0xa0) != 0) {
              lVar1 = *(long *)(param_1 + 0xa0);
            }
            for (plVar4 = *(long **)(lVar1 + 0x170); plVar4 != (long *)0x0;
                plVar4 = (long *)plVar4[1]) {
              if ((*plVar4 == param_2) && ((int)plVar4[3] == param_7)) goto LAB_010d7e1c;
            }
            plVar4 = (long *)codeRowTrigger(param_1,param_2,param_6,param_7);
            if (plVar4 != (long *)0x0) {
LAB_010d7e1c:
              uVar9 = *(uint *)((long)plVar4 + (param_4 & 0xffffffff) * 4 + 0x1c) | uVar9;
            }
          }
          else {
            uVar9 = 0xffffffff;
          }
        }
        else if (0 < (int)*param_3) {
          uVar5 = 0;
          do {
            if (0 < (int)*(uint *)(plVar4 + 1)) {
              uVar6 = 0;
LAB_010d7d70:
              pbVar7 = *(byte **)(*plVar4 + uVar6 * 0x10);
              pbVar8 = *(byte **)(param_3 + uVar5 * 6 + 4);
              do {
                bVar2 = *pbVar7;
                if (bVar2 == *pbVar8) {
                  if (bVar2 == 0) goto LAB_010d7d08;
                }
                else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar8])
                goto LAB_010d7db0;
                pbVar7 = pbVar7 + 1;
                pbVar8 = pbVar8 + 1;
              } while( true );
            }
LAB_010d7dbc:
            uVar5 = uVar5 + 1;
          } while (uVar5 != *param_3);
        }
      }
      param_2 = *(long *)(param_2 + 0x40);
    } while (param_2 != 0);
  }
  return uVar9;
LAB_010d7db0:
  uVar6 = uVar6 + 1;
  if (uVar6 == *(uint *)(plVar4 + 1)) goto LAB_010d7dbc;
  goto LAB_010d7d70;
}

