
ulonglong FUN_14002cc80(longlong *param_1,uint param_2,longlong *param_3,int param_4)

{
  uint uVar1;
  undefined8 *puVar2;
  longlong lVar3;
  uint uVar4;
  uint uVar5;
  ulonglong uVar6;
  uint uVar7;
  int iVar8;
  longlong local_60;
  uint local_58;
  uint local_54;
  char *local_50;
  byte local_41;
  
  uVar4 = 0;
  uVar7 = (uint)param_3;
  if (1 < uVar7) {
    iVar8 = (uVar7 - 2) - (uVar7 - 2) % (*(uint *)(param_1 + 7) / 5 + 1);
    uVar4 = iVar8 + (uint)(iVar8 + 1U == DAT_14011ca20 / *(uint *)((longlong)param_1 + 0x34)) + 2;
  }
  if ((uVar4 != uVar7) && (uVar7 != DAT_14011ca20 / *(uint *)((longlong)param_1 + 0x34) + 1)) {
    if (*(int *)(*(longlong *)(param_1[3] + 0x50) + 0x24) == 0) {
      return 0x65;
    }
    uVar6 = FUN_14002d8b0(param_1,uVar7,(char *)&local_41,&local_58);
    if ((int)uVar6 != 0) {
      return uVar6;
    }
    if (local_41 == 2) {
      if (param_4 == 0) {
        uVar6 = FUN_14002db10(param_1,(longlong *)&local_50,(uint *)&local_60,param_3,'\x01');
        if ((int)uVar6 != 0) {
          return uVar6;
        }
        FUN_14002da50((longlong)local_50);
      }
    }
    else {
      if (local_41 == 1) {
        FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                      0x10f01);
        return 0xb;
      }
      uVar6 = FUN_14002b630(param_1,param_3,(longlong *)&local_50);
      if ((int)uVar6 != 0) {
        return uVar6;
      }
      uVar4 = 0;
      if (param_4 == 0) {
        uVar4 = param_2;
      }
      do {
        uVar6 = FUN_14002db10(param_1,&local_60,&local_54,(longlong *)(ulonglong)uVar4,
                              (param_4 == 0) * '\x02');
        if ((int)uVar6 != 0) {
          if (local_50 == (char *)0x0) {
            return uVar6;
          }
          puVar2 = *(undefined8 **)(local_50 + 0x70);
          if ((*(byte *)((longlong)puVar2 + 0x34) & 0x20) == 0) {
            FUN_1400208a0(puVar2);
            return uVar6 & 0xffffffff;
          }
          lVar3 = puVar2[5];
          *(int *)(lVar3 + 0x98) = *(int *)(lVar3 + 0x98) + -1;
          puVar2[4] = *(undefined8 *)(lVar3 + 0xa8);
          *(undefined8 **)(lVar3 + 0xa8) = puVar2;
          (**(code **)(**(longlong **)(lVar3 + 0x48) + 0x90))
                    (*(longlong **)(lVar3 + 0x48),
                     (ulonglong)(*(int *)(puVar2 + 6) - 1) * *(longlong *)(lVar3 + 0xc0),puVar2[1]);
          return uVar6 & 0xffffffff;
        }
        if (local_60 != 0) {
          puVar2 = *(undefined8 **)(local_60 + 0x70);
          if ((*(byte *)((longlong)puVar2 + 0x34) & 0x20) == 0) {
            FUN_1400208a0(puVar2);
          }
          else {
            lVar3 = puVar2[5];
            *(int *)(lVar3 + 0x98) = *(int *)(lVar3 + 0x98) + -1;
            puVar2[4] = *(undefined8 *)(lVar3 + 0xa8);
            *(undefined8 **)(lVar3 + 0xa8) = puVar2;
            (**(code **)(**(longlong **)(lVar3 + 0x48) + 0x90))
                      (*(longlong **)(lVar3 + 0x48),
                       (ulonglong)(*(int *)(puVar2 + 6) - 1) * *(longlong *)(lVar3 + 0xc0),puVar2[1]
                      );
          }
        }
      } while ((param_4 != 0) && (param_2 < local_54));
      uVar6 = FUN_14002e780(param_1,local_50,(ulonglong)local_41,(longlong *)(ulonglong)local_58,
                            local_54,param_4);
      FUN_14002da50((longlong)local_50);
      if ((int)uVar6 != 0) {
        return uVar6 & 0xffffffff;
      }
    }
  }
  if (param_4 == 0) {
    uVar4 = DAT_14011ca20 / *(uint *)((longlong)param_1 + 0x34);
    do {
      do {
        uVar1 = uVar7;
        uVar7 = uVar1 - 1;
      } while ((-2 - uVar4) + uVar7 == -1);
      uVar5 = 0;
      if (1 < uVar7) {
        uVar1 = uVar1 - 3;
        iVar8 = uVar1 - uVar1 % (*(uint *)(param_1 + 7) / 5 + 1);
        uVar5 = iVar8 + (uint)(iVar8 + 1U == uVar4) + 2;
      }
    } while (uVar7 == uVar5);
    *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    *(uint *)(param_1 + 8) = uVar7;
  }
  return 0;
}

