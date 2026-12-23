
bool FUN_1400a3000(ulonglong *param_1,byte *param_2,undefined8 param_3,undefined8 param_4)

{
  byte bVar1;
  byte bVar2;
  bool bVar3;
  uint *puVar4;
  uint *puVar5;
  longlong lVar6;
  longlong *plVar7;
  longlong *plVar8;
  byte *pbVar9;
  ulonglong uVar10;
  
  bVar3 = false;
  if ((*(byte *)(*param_1 + 0x5c) & 0x80) == 0) {
    bVar1 = *param_2;
    uVar10 = (ulonglong)bVar1;
    if (((bVar1 == 0x35) || (bVar1 == 0x2d)) && ((param_2[4] & 1) == 0)) {
      pbVar9 = param_2;
      puVar4 = FUN_14007bd30(*(char **)(param_2 + 0x10),param_2,uVar10,param_4);
      puVar5 = FUN_14007bd30(*(char **)(param_2 + 0x18),pbVar9,uVar10,param_4);
      bVar3 = false;
      if (((char)puVar4 == (char)puVar5) || ('B' < (char)puVar5 && 'B' < (char)puVar4)) {
        lVar6 = FUN_140015cd0(param_1,(longlong)param_2);
        bVar3 = true;
        if ((lVar6 != 0) && (*(code **)(lVar6 + 0x18) != FUN_14009ba00)) {
          pbVar9 = *(byte **)(param_2 + 0x18);
          plVar7 = FUN_140055ee0(param_1,*(byte **)(param_2 + 0x10));
          if (plVar7 == (longlong *)0x0) {
            plVar7 = *(longlong **)(*param_1 + 0x10);
          }
          plVar8 = FUN_140055ee0(param_1,pbVar9);
          if (plVar8 == (longlong *)0x0) {
            plVar8 = *(longlong **)(*param_1 + 0x10);
          }
          lVar6 = 0;
          do {
            bVar1 = *(byte *)(*plVar7 + lVar6);
            bVar2 = *(byte *)(*plVar8 + lVar6);
            if (bVar1 == bVar2) {
              if ((ulonglong)bVar1 == 0) goto LAB_1400a3113;
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[bVar2]) {
LAB_1400a3113:
              return bVar1 == bVar2;
            }
            lVar6 = lVar6 + 1;
          } while( true );
        }
      }
    }
  }
  return bVar3;
}

