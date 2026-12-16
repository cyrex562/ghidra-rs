
void srand(c_uint seed)

{
  rand_state.s._0_4_ = 0;
  rand_state.s._4_4_ = seed;
  return;
}

