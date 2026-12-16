
void remque(anyopaque *element)

{
  undefined4 *puVar1;
  
                    /* Unresolved local var: c.search.Node * e@[???] */
  if (*(int *)element == 0) {
    puVar1 = *(undefined4 **)(element + 4);
  }
  else {
                    /* Unresolved local var: c.search.Node * next@[DW_OP_reg5(r5)] */
    puVar1 = *(undefined4 **)(element + 4);
    *(undefined4 **)(*(int *)element + 4) = puVar1;
  }
  if (puVar1 != (undefined4 *)0x0) {
                    /* Unresolved local var: c.search.Node * prev@[DW_OP_reg4(r4)] */
    *puVar1 = *(undefined4 *)element;
  }
  return;
}

