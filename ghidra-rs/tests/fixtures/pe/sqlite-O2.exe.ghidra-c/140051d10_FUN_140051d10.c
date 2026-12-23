
longlong * FUN_140051d10(longlong *param_1)

{
  longlong lVar1;
  longlong lVar2;
  ulonglong uVar3;
  longlong *plVar4;
  longlong *plVar5;
  longlong *plVar6;
  undefined1 (*pauVar7) [16];
  longlong *plVar8;
  longlong *local_178 [40];
  longlong local_38;
  longlong *local_30;
  
  FUN_1400d1de0((undefined1 (*) [16])local_178,0,0x140);
  plVar6 = (longlong *)0x0;
  if (param_1 != (longlong *)0x0) {
    plVar6 = (longlong *)0x0;
    do {
      plVar4 = (longlong *)param_1[1];
      param_1[1] = 0;
      pauVar7 = (undefined1 (*) [16])local_178;
      if (plVar6 != (longlong *)0x0) {
        uVar3 = 0;
        do {
          plVar8 = &local_38;
          do {
            lVar2 = *plVar6;
            plVar5 = param_1;
            while( true ) {
              param_1 = plVar5;
              if (lVar2 <= *param_1) break;
              plVar8[1] = (longlong)param_1;
              plVar8 = param_1;
              plVar5 = (longlong *)param_1[1];
              if ((longlong *)param_1[1] == (longlong *)0x0) {
                plVar5 = plVar6;
                goto LAB_140051dd6;
              }
            }
            if (lVar2 < *param_1) {
              plVar8[1] = (longlong)plVar6;
              plVar8 = plVar6;
            }
            plVar6 = (longlong *)plVar6[1];
            plVar5 = param_1;
          } while (plVar6 != (longlong *)0x0);
LAB_140051dd6:
          plVar8[1] = (longlong)plVar5;
          param_1 = local_30;
          *(undefined8 *)*pauVar7 = 0;
          uVar3 = (ulonglong)((int)uVar3 + 1);
          pauVar7 = (undefined1 (*) [16])(local_178 + uVar3);
          plVar6 = local_178[uVar3];
        } while (plVar6 != (longlong *)0x0);
      }
      *(longlong **)*pauVar7 = param_1;
      param_1 = plVar4;
      plVar6 = local_178[0];
    } while (plVar4 != (longlong *)0x0);
  }
  lVar2 = 1;
  do {
    plVar4 = local_178[lVar2];
    if (plVar4 != (longlong *)0x0) {
      if (plVar6 == (longlong *)0x0) {
        plVar6 = plVar4;
      }
      else {
        plVar8 = &local_38;
        do {
          lVar1 = *plVar6;
          plVar5 = plVar4;
          while( true ) {
            plVar4 = plVar5;
            if (lVar1 <= *plVar4) break;
            plVar8[1] = (longlong)plVar4;
            plVar8 = plVar4;
            plVar5 = (longlong *)plVar4[1];
            if ((longlong *)plVar4[1] == (longlong *)0x0) {
              plVar4 = plVar6;
              goto LAB_140051e96;
            }
          }
          if (lVar1 < *plVar4) {
            plVar8[1] = (longlong)plVar6;
            plVar8 = plVar6;
          }
          plVar6 = (longlong *)plVar6[1];
        } while (plVar6 != (longlong *)0x0);
LAB_140051e96:
        plVar8[1] = (longlong)plVar4;
        plVar6 = local_30;
      }
    }
    lVar2 = lVar2 + 1;
    if (lVar2 == 0x28) {
      return plVar6;
    }
  } while( true );
}

