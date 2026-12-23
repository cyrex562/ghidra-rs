
undefined8 FUN_14001b530(longlong param_1,longlong param_2,undefined4 param_3,uint *param_4)

{
  byte bVar1;
  undefined4 uVar2;
  uint uVar3;
  longlong *plVar4;
  undefined8 *puVar5;
  uint uVar6;
  undefined8 uVar7;
  longlong *plVar8;
  longlong lVar9;
  undefined8 *puVar10;
  int iVar11;
  ulonglong uVar12;
  longlong lVar13;
  
  if (param_2 == 0) {
    lVar9 = *(longlong *)(param_1 + 0x20);
LAB_14001b619:
    uVar12 = 0;
LAB_14001b627:
    plVar8 = *(longlong **)(lVar9 + 8 + uVar12 * 0x20);
    if (plVar8 == (longlong *)0x0) {
      uVar7 = 1;
    }
    else {
      plVar4 = (longlong *)plVar8[1];
      plVar4[1] = *plVar8;
      puVar5 = (undefined8 *)*plVar4;
      plVar8 = (longlong *)puVar5[9];
      puVar10 = puVar5;
      switch(param_3) {
      default:
        uVar2 = *(undefined4 *)(param_1 + 0x290);
        if (*plVar8 == 0) {
          uVar7 = 0xc;
        }
        else {
          uVar7 = (**(code **)(*plVar8 + 0x50))(plVar8,param_3,param_4);
        }
        *(undefined4 *)(param_1 + 0x290) = uVar2;
        break;
      case 0x1c:
        puVar10 = puVar5 + 10;
        if (puVar5[0x24] != 0) {
          puVar10 = (undefined8 *)(puVar5[0x24] + 0x10);
        }
      case 0x1b:
        plVar8 = (longlong *)*puVar10;
      case 7:
        *(longlong **)param_4 = plVar8;
        uVar7 = 0;
        break;
      case 0x23:
        *param_4 = *(uint *)((longlong)puVar5 + 0x84);
        uVar7 = 0;
        break;
      case 0x26:
        uVar6 = *(int *)((longlong)plVar4 + 0x34) - (int)plVar4[7];
        if ((int)uVar6 <= (int)(uint)*(byte *)((longlong)plVar4 + 0x26)) {
          uVar6 = (uint)*(byte *)((longlong)plVar4 + 0x26);
        }
        uVar3 = *param_4;
        *param_4 = uVar6;
        uVar7 = 0;
        if ((uVar3 < 0x100) &&
           (*(char *)((longlong)plVar4 + 0x26) = (char)uVar3, (*(byte *)(plVar4 + 5) & 2) == 0)) {
          uVar6 = *(int *)((longlong)plVar4 + 0x34) - (int)plVar4[7];
          if ((int)uVar6 < (int)uVar3) {
            uVar6 = uVar3;
          }
          FUN_140021d10((longlong)puVar5,(uint *)((longlong)plVar4 + 0x34),uVar6);
          uVar7 = 0;
          *(uint *)(plVar4 + 7) = *(int *)((longlong)plVar4 + 0x34) - (uVar6 & 0xffff);
        }
      }
    }
  }
  else {
    uVar7 = 1;
    if (0 < *(int *)(param_1 + 0x28)) {
      uVar12 = (ulonglong)(*(int *)(param_1 + 0x28) - 1);
      lVar9 = *(longlong *)(param_1 + 0x20);
      plVar8 = (longlong *)(uVar12 * 0x20 + lVar9);
      do {
        iVar11 = (int)uVar12;
        if (*plVar8 != 0) {
          lVar13 = 0;
          do {
            bVar1 = *(byte *)(*plVar8 + lVar13);
            if (bVar1 == *(byte *)(param_2 + lVar13)) {
              if ((ulonglong)bVar1 == 0) {
                if (iVar11 < 0) {
                  return 1;
                }
                goto LAB_14001b627;
              }
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(param_2 + lVar13)])
            break;
            lVar13 = lVar13 + 1;
          } while( true );
        }
        if (iVar11 == 0) {
          lVar13 = 0;
          do {
            bVar1 = (&DAT_1400ff83a)[lVar13];
            if (bVar1 == *(byte *)(param_2 + lVar13)) {
              if ((ulonglong)bVar1 == 0) goto LAB_14001b619;
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(param_2 + lVar13)])
            break;
            lVar13 = lVar13 + 1;
          } while( true );
        }
        plVar8 = plVar8 + -4;
        uVar12 = (ulonglong)(iVar11 - 1);
      } while (0 < iVar11);
    }
  }
  return uVar7;
}

