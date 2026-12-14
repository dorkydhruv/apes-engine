//! Iterative (non-recursive) Tarjan strongly connected components (SCC) engine.
//!
//! Pre-allocates reusable workspace buffers and uses generation-stamped `O(1)` subset
//! membership checks so `find_cyclic_subset` runs in `O(|subset| + |E_out(subset)|)`
//! without clearing `O(N)` arrays between demotion steps.

const UNVISITED: u32 = u32::MAX;

#[derive(Clone, Copy, Debug)]
struct DfsFrame {
    v: u32,
    edge_pos: usize,
}

/// Reusable arena for iterative Tarjan SCC detection.
#[derive(Debug, Default)]
pub struct TarjanWorkspace {
    index: Vec<u32>,
    lowlink: Vec<u32>,
    on_stack: Vec<bool>,
    active_stamp: Vec<u32>,
    cur_stamp: u32,
    tarjan_stack: Vec<u32>,
    dfs_stack: Vec<DfsFrame>,
    neighbor_arena: Vec<u32>,
    frame_slice: Vec<(usize, usize)>,
}

impl TarjanWorkspace {
    /// Creates a workspace pre-sized for `capacity` vertices.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            index: vec![UNVISITED; capacity],
            lowlink: vec![0; capacity],
            on_stack: vec![false; capacity],
            active_stamp: vec![0; capacity],
            cur_stamp: 0,
            tarjan_stack: Vec::with_capacity(capacity),
            dfs_stack: Vec::with_capacity(capacity),
            neighbor_arena: Vec::with_capacity(capacity * 2),
            frame_slice: vec![(0, 0); capacity],
        }
    }

    fn ensure_capacity(&mut self, n: usize) {
        if self.index.len() < n {
            self.index.resize(n, UNVISITED);
            self.lowlink.resize(n, 0);
            self.on_stack.resize(n, false);
            self.active_stamp.resize(n, 0);
            self.frame_slice.resize(n, (0, 0));
        }
    }

    fn next_stamp(&mut self, n: usize) -> u32 {
        if self.cur_stamp == u32::MAX {
            self.active_stamp[..n].fill(0);
            self.cur_stamp = 1;
        } else {
            self.cur_stamp += 1;
        }
        self.cur_stamp
    }

    /// Finds all cyclic components (SCCs with `>= 2` vertices) across `0..n`.
    ///
    /// Appends each cyclic component (sorted ascending by vertex id for canonical determinism)
    /// into `out`.
    pub fn find_cyclic_all<F>(&mut self, n: usize, mut push_neighbors: F, out: &mut Vec<Vec<u32>>)
    where
        F: FnMut(u32, &mut Vec<u32>),
    {
        self.ensure_capacity(n);
        let stamp = self.next_stamp(n);
        for i in 0..n {
            self.index[i] = UNVISITED;
            self.on_stack[i] = false;
            self.active_stamp[i] = stamp;
        }
        self.neighbor_arena.clear();
        self.tarjan_stack.clear();
        self.dfs_stack.clear();

        let mut clock: u32 = 0;
        for start in 0..n {
            if self.index[start] == UNVISITED {
                let Ok(root) = u32::try_from(start) else {
                    break;
                };
                self.run_from(root, stamp, &mut clock, &mut push_neighbors, out);
            }
        }
    }

    /// Finds all cyclic components (`>= 2` vertices) in the subgraph induced by `subset`.
    ///
    /// Runs in `O(|subset| + |E_out(subset)|)` without touching buffers outside `subset`.
    pub fn find_cyclic_subset<F>(
        &mut self,
        total_vertices: usize,
        subset: &[u32],
        mut push_neighbors: F,
        out: &mut Vec<Vec<u32>>,
    ) where
        F: FnMut(u32, &mut Vec<u32>),
    {
        if subset.len() < 2 {
            return;
        }
        self.ensure_capacity(total_vertices);
        let stamp = self.next_stamp(total_vertices);
        for &v in subset {
            let vi = v as usize;
            self.index[vi] = UNVISITED;
            self.on_stack[vi] = false;
            self.active_stamp[vi] = stamp;
        }
        self.neighbor_arena.clear();
        self.tarjan_stack.clear();
        self.dfs_stack.clear();

        let mut clock: u32 = 0;
        for &root in subset {
            if self.index[root as usize] == UNVISITED {
                self.run_from(root, stamp, &mut clock, &mut push_neighbors, out);
            }
        }
    }

    fn enter_vertex<F>(&mut self, v: u32, stamp: u32, clock: &mut u32, push_neighbors: &mut F)
    where
        F: FnMut(u32, &mut Vec<u32>),
    {
        let vi = v as usize;
        self.index[vi] = *clock;
        self.lowlink[vi] = *clock;
        *clock += 1;
        self.on_stack[vi] = true;
        self.tarjan_stack.push(v);

        let start = self.neighbor_arena.len();
        push_neighbors(v, &mut self.neighbor_arena);
        let mut write = start;
        let end = self.neighbor_arena.len();
        for read in start..end {
            let w = self.neighbor_arena[read];
            if self.active_stamp.get(w as usize).copied() == Some(stamp) {
                self.neighbor_arena[write] = w;
                write += 1;
            }
        }
        self.neighbor_arena.truncate(write);
        self.frame_slice[vi] = (start, write);
        self.dfs_stack.push(DfsFrame { v, edge_pos: start });
    }

    fn run_from<F>(
        &mut self,
        root: u32,
        stamp: u32,
        clock: &mut u32,
        push_neighbors: &mut F,
        out: &mut Vec<Vec<u32>>,
    ) where
        F: FnMut(u32, &mut Vec<u32>),
    {
        self.enter_vertex(root, stamp, clock, push_neighbors);

        while let Some(frame) = self.dfs_stack.last_mut() {
            let v = frame.v;
            let vi = v as usize;
            let (_, end) = self.frame_slice[vi];

            if frame.edge_pos < end {
                let w = self.neighbor_arena[frame.edge_pos];
                frame.edge_pos += 1;
                let wi = w as usize;
                if self.index[wi] == UNVISITED {
                    self.enter_vertex(w, stamp, clock, push_neighbors);
                } else if self.on_stack[wi] && self.index[wi] < self.lowlink[vi] {
                    self.lowlink[vi] = self.index[wi];
                }
            } else {
                self.dfs_stack.pop();
                if let Some(parent) = self.dfs_stack.last() {
                    let pi = parent.v as usize;
                    if self.lowlink[vi] < self.lowlink[pi] {
                        self.lowlink[pi] = self.lowlink[vi];
                    }
                }
                if self.lowlink[vi] == self.index[vi] {
                    if self.tarjan_stack.last().copied() == Some(v) {
                        self.tarjan_stack.pop();
                        self.on_stack[vi] = false;
                    } else {
                        let mut comp = Vec::new();
                        while let Some(w) = self.tarjan_stack.pop() {
                            self.on_stack[w as usize] = false;
                            comp.push(w);
                            if w == v {
                                break;
                            }
                        }
                        if comp.len() >= 2 {
                            comp.sort_unstable();
                            out.push(comp);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deep_50k_chain_does_not_overflow_stack_and_has_no_cycles() {
        let n = 50_000usize;
        let mut ws = TarjanWorkspace::with_capacity(n);
        let mut comps = Vec::new();
        ws.find_cyclic_all(
            n,
            |v, out| {
                let next = (v as usize) + 1;
                if next < n
                    && let Ok(nx) = u32::try_from(next)
                {
                    out.push(nx);
                }
            },
            &mut comps,
        );
        assert!(comps.is_empty());
    }

    #[test]
    fn matches_bruteforce_mutual_reachability_and_subset_scan() {
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        let mut ws = TarjanWorkspace::with_capacity(16);
        for _ in 0..200 {
            let n = ((next_u64() % 12) + 2) as usize;
            let mut adj = vec![vec![false; n]; n];
            for (u, row) in adj.iter_mut().enumerate() {
                for (v, cell) in row.iter_mut().enumerate() {
                    if u != v && next_u64() % 5 == 0 {
                        *cell = true;
                    }
                }
            }

            let mut reach = adj.clone();
            for k in 0..n {
                for i in 0..n {
                    for j in 0..n {
                        if reach[i][k] && reach[k][j] {
                            reach[i][j] = true;
                        }
                    }
                }
            }
            let mut visited = vec![false; n];
            let mut expected: Vec<Vec<u32>> = Vec::new();
            for i in 0..n {
                if visited[i] {
                    continue;
                }
                let mut comp = Vec::new();
                for j in 0..n {
                    if i == j || (reach[i][j] && reach[j][i]) {
                        visited[j] = true;
                        if let Ok(ju) = u32::try_from(j) {
                            comp.push(ju);
                        }
                    }
                }
                if comp.len() >= 2 {
                    comp.sort_unstable();
                    expected.push(comp);
                }
            }
            expected.sort();

            let mut actual = Vec::new();
            ws.find_cyclic_all(
                n,
                |u, out| {
                    for (v, &has) in adj[u as usize].iter().enumerate() {
                        if has && let Ok(vu) = u32::try_from(v) {
                            out.push(vu);
                        }
                    }
                },
                &mut actual,
            );
            actual.sort();
            assert_eq!(actual, expected);

            let subset: Vec<u32> = (0..n)
                .filter(|_| next_u64() % 2 == 0)
                .filter_map(|i| u32::try_from(i).ok())
                .collect();
            let mut in_sub = vec![false; n];
            for &s in &subset {
                in_sub[s as usize] = true;
            }
            let mut sub_reach = vec![vec![false; n]; n];
            for i in 0..n {
                for j in 0..n {
                    if in_sub[i] && in_sub[j] && adj[i][j] {
                        sub_reach[i][j] = true;
                    }
                }
            }
            for k in 0..n {
                if !in_sub[k] {
                    continue;
                }
                for i in 0..n {
                    for j in 0..n {
                        if sub_reach[i][k] && sub_reach[k][j] {
                            sub_reach[i][j] = true;
                        }
                    }
                }
            }
            let mut sub_vis = vec![false; n];
            let mut sub_expected: Vec<Vec<u32>> = Vec::new();
            for &si in &subset {
                let i = si as usize;
                if sub_vis[i] {
                    continue;
                }
                let mut comp = Vec::new();
                for &sj in &subset {
                    let j = sj as usize;
                    if i == j || (sub_reach[i][j] && sub_reach[j][i]) {
                        sub_vis[j] = true;
                        comp.push(sj);
                    }
                }
                if comp.len() >= 2 {
                    comp.sort_unstable();
                    sub_expected.push(comp);
                }
            }
            sub_expected.sort();

            let mut sub_actual = Vec::new();
            ws.find_cyclic_subset(
                n,
                &subset,
                |u, out| {
                    for (v, &has) in adj[u as usize].iter().enumerate() {
                        if has && let Ok(vu) = u32::try_from(v) {
                            out.push(vu);
                        }
                    }
                },
                &mut sub_actual,
            );
            sub_actual.sort();
            assert_eq!(sub_actual, sub_expected);
        }
    }
}
