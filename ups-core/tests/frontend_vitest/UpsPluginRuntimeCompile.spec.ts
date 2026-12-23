import { frontendPath } from '@plugin-test-paths'
import { describe, expect, it } from 'vitest'
import fs from 'node:fs/promises'
import path from 'node:path'
import * as vue from 'vue'
import * as pluginUi from '@/shared/plugin-sdk/plugin-ui'
import { loadModule } from 'vue3-sfc-loader'

const pluginRoot = frontendPath(__dirname)

const sharedModuleCache = {
  vue,
  '@tenon/plugin-ui': pluginUi,
}

async function listVueFiles(root: string, current = root): Promise<string[]> {
  const result: string[] = []
  for (const entry of await fs.readdir(current, { withFileTypes: true })) {
    const fullPath = path.join(current, entry.name)
    if (entry.isDirectory()) {
      result.push(...await listVueFiles(root, fullPath))
    } else if (entry.isFile() && entry.name.endsWith('.vue')) {
      result.push(path.relative(root, fullPath).replaceAll(path.sep, '/'))
    }
  }
  return result
}

async function loadUpsComponent(entry: string) {
  return loadModule(`./${entry}`, {
    moduleCache: sharedModuleCache,
    async getFile(url: string) {
      const normalized = String(url || '').replace(/^.\//, '')
      const candidates = path.extname(normalized)
        ? [normalized]
        : ['.ts', '.tsx', '.vue', '.mjs', '.js', '.jsx', '.json'].map((extension) => `${normalized}${extension}`)
      let lastError: unknown = null
      for (const candidate of candidates) {
        try {
          return await fs.readFile(path.join(pluginRoot, candidate), 'utf8')
        } catch (error) {
          lastError = error
        }
      }
      throw lastError
    },
    addStyle() {},
    async handleModule(type: string) {
      if (type === '.css') return {}
      return undefined
    },
    log() {},
  })
}

describe('ups-core runtime SFC compilation', () => {
  it('loads every UPS Vue file through vue3-sfc-loader', async () => {
    const failures: Array<{ file: string; message: string }> = []
    let checked = 0

    for (const file of await listVueFiles(pluginRoot)) {
      checked += 1
      try {
        await loadUpsComponent(file)
      } catch (error: unknown) {
        failures.push({
          file,
          message: error instanceof Error ? error.message : String(error),
        })
      }
    }

    expect({ checked, failures }).toEqual({ checked, failures: [] })
  }, 60000)
})
